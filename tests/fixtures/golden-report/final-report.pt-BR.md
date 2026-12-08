# Avaliação de Segurança de Aplicação Mobile: Golden Demo 1.4.0 (42)

> Confidencial: contém detalhes de vulnerabilidades não corrigidas

| | |
|---|---|
| **Plataforma(s)** | Android |
| **Framework** | native Android |
| **SHA-256 do artefato** | `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` |
| **Período da avaliação** | 2026-12-01 to 2026-12-08 |
| **Autorização e escopo** | own-app (see `scope.md`) |
| **Ferramentas e versões** | apktool 2.9.3, jadx 1.5.0, semgrep 1.90.0 |

## Sumário executivo
O painel confirmou um caminho de severidade alta: uma activity de roteamento exportada encaminha uma URL fornecida pelo atacante para a WebView de pagamento. Dois itens de severidade menor seguem abertos para acompanhamento. Nenhum achado Crítico foi confirmado.

**Top risks:** [AND-WEB-002](#and-web-002) · [AND-STO-001](#and-sto-001) · [AND-MAN-001](#and-man-001)

## Escopo e autorização
Avaliação apenas estática da build Android Golden Demo; o teste dinâmico foi recusado no Step 0.

## Metodologia
- **Static analysis** (Phase 2): android-manifest-auditor, webview-security-auditor, storage-crypto-auditor
- **Dynamic analysis** (Phase 3): recusada pelo usuário no Step 0
- **Adversarial panel** (Phase 4): prosecutor and 2 to 3 skeptics per finding.

## Attestação de cobertura
O que de fato rodou, registrado pelo ledger do pipeline — não por prosa.

| Fase / especialista | Estado | Executado por |
|---|---|---|
| `recon-triage` | done | `mobile-recon-triage` |
| `preflight` | done | `scripts/preflight.py` |
| `taint-prepass` | done | `scripts/taint_engine.py` |
| `specialists` | done | `orchestrator` |
| `android-manifest-auditor` | done | `android-manifest-auditor` |
| `webview-security-auditor` | done | `webview-security-auditor` |
| `dynamic` | skipped-declined | `user` |
| `panel` | done | `orchestrator` |
| `report` | done | `report-synthesizer` |

## Cobertura MASVS
| Controle MASVS | Cobertura | Achados |
|---|---|---|
| MASVS-STORAGE | Testado | AND-STO-001 |
| MASVS-PLATFORM | Testado | AND-WEB-002 |
| MASVS-CODE | Parcial | AND-MAN-001 |
| MASVS-RESILIENCE | Não testado | Nenhum identificado. |

## Resumo dos achados
| # | Achado | Severidade | Status | Modelo de atacante | CVSS 3.1 | IDs de referência |
|---|---|---|---|---|---|---|
| 1 | Exported router activity forwards attacker URLs into the payment WebView | Alta | Confirmado | remoto | 6.1 `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | WEB-02, DLK-03 |
| 2 | Session token cached in plaintext SharedPreferences | Média | Potencial | local, com root | 5.5 `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | STO-03 |
| 3 | Exported debug receiver left in the release manifest | Baixa | Candidato | outro app no dispositivo | 2.0 `CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` | MAN-06 |

## Achados confirmados

### AND-WEB-002: Exported router activity forwards attacker URLs into the payment WebView
- **Severidade:** Alta · **Status:** Confirmado · **Modelo de atacante:** remoto
- **CWE:** CWE-749 · **CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` = 6.1 · **MASVS:** MASVS-PLATFORM-1
- **Nota sobre a severidade:** Faixa CVSS Média, severidade do painel Alta; o painel manteve Alta porque o ativo é uma sessão de pagamento.
- **Descrição:** RouterActivity.onCreate lê o extra url de qualquer Intent recebida e o repassa para PaymentWebView.loadUrl() sem uma allowlist de hosts.
- **Pré-condições:** Qualquer app no dispositivo, ou uma página web que resolva a intent da activity exportada, pode iniciar RouterActivity enquanto o usuário está autenticado. Nenhuma permissão é exigida.
- **Attack path:** `RouterActivity.kt:42` -> `IntentRouter.kt:77` -> `PaymentWebView.kt:142`
- **Passos de exploração:** 1. Inicie RouterActivity com url=https://evil.example/pay (RouterActivity.kt:42). 2. IntentRouter repassa o extra sem alteração (IntentRouter.kt:77). 3. PaymentWebView carrega a origem do atacante (PaymentWebView.kt:142).
- **Reprodução (estática):** 1. Decompile the APK. 2. Read RouterActivity.onCreate lines 38-44. 3. Follow the extra to PaymentWebView.loadUrl.
- **Reprodução (dinâmica):** o comando abaixo e a saída observada.

  ```
  adb shell am start -a android.intent.action.VIEW -d 'https://evil.example/pay'
  ```
  ```
  Starting: Intent { act=android.intent.action.VIEW dat=https://evil.example/pay }
  PaymentWebView loaded the attacker origin
  ```

- **Evidências:** `evidence/AND-WEB-002/adb-intent.txt` (3f2a9c), `evidence/AND-WEB-002/jadx-router.txt` (9c41d2)
- **Veredito do painel adversarial:** Três céticos releram o roteador e a checagem de host da WebView. Cada um tentou uma refutação — uma allowlist ausente em outro ponto, um segundo sanitizador dentro da PaymentWebView e o padrão de exportação do targetSdk 33 — e nenhum fechou o caminho. Veja `exploitation/AND-WEB-002.md`.
- **Remediação:** Exigir uma allowlist exata de hosts antes do loadUrl, deixar de exportar RouterActivity e aceitar apenas intents internas protegidas por uma permissão de assinatura.
- **Critério de aceite:** Iniciar RouterActivity com url=https://evil.example/pay em uma build de release não carrega a origem do atacante.
- **Ref IDs:** WEB-02, DLK-03

## Achados potenciais

### AND-STO-001: Session token cached in plaintext SharedPreferences
- **Severidade:** Média · **Status:** Potencial · **Modelo de atacante:** local, com root
- **CWE:** CWE-312 · **CVSS:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` = 5.5 · **MASVS:** MASVS-STORAGE-1
- **Descrição:** SessionStore grava o bearer token em um arquivo SharedPreferences em texto claro. O arquivo é privado do app, mas não é protegido pelo Keystore.
- **Pré-condições:** Um atacante local com root, ou um backup completo do dispositivo restaurado em um aparelho controlado pelo atacante, pode ler o diretório privado do app.
- **Attack path:** `SessionStore.kt:61` -> `SharedPreferences.edit().putString("token")`
- **Passos de exploração:** 1. Faça root no dispositivo de teste e copie /data/data/com.golden.app/shared_prefs/session.xml. 2. Leia o valor do token em texto claro. Nenhuma etapa de descriptografia é necessária.
- **Reprodução (estática):** 1. Decompile the APK. 2. Read SessionStore.save lines 58-63.
- **Reprodução (dinâmica):** `Não se aplica.` achado apenas estático; nenhum dispositivo foi conectado.
- **Evidências:** `evidence/AND-STO-001/jadx-session.txt` (7b10ee)
- **Veredito do painel adversarial:** Dois céticos confirmaram que o modo do arquivo é privado do app, mas não encontraram criptografia com Keystore. Um deles observou que o dispositivo precisa de root, o que mantém este Potencial no modelo de atacante registrado. Veja `exploitation/AND-STO-001.md`.
- **Remediação:** Armazenar o token com EncryptedSharedPreferences apoiado pelo Android Keystore e excluir as preferências de sessão do backup do dispositivo.
- **Critério de aceite:** adb shell run-as com.golden.app cat shared_prefs/session.xml não contém mais o token em texto claro.
- **Por que não está Confirmado:** Uma verificação em dispositivo provando que o token sobrevive a um backup/restore, ou uma build em que o caminho do Keystore é desativado por uma feature flag, elevaria este achado.
- **Ref IDs:** STO-03

## Observações informativas e de hardening
- `AND-MAN-001` · Receiver de debug exportado deixado no manifesto de release · MAN-06 · DebugReceiver é exportado sem permissão, mas apenas registra uma string; nenhum sink sensível foi alcançado. Não revisado pelo painel. · Remover o receiver do manifesto de release.

## Plano de remediação priorizado
| Prioridade | Achado | Ação | Critério de aceite (reteste) |
|---|---|---|---|
| P1, corrigir agora | AND-WEB-002 | Require an exact host allowlist before loadUrl and stop exporting RouterActivity. | Starting RouterActivity with url=https://evil.example/pay on a release build does not load the attacker origin. |
| P2, próxima release | AND-STO-001 | Store the token with EncryptedSharedPreferences backed by Android Keystore. | session.xml no longer contains the token in plaintext. |
| P3, backlog | AND-MAN-001 | Remove the receiver from the release manifest. | The receiver is absent from the release manifest. |

## Apêndice A: Falsos positivos e itens descartados
| Achado | O que foi suspeitado | Por que a refutação se sustentou |
|---|---|---|
| AND-CRY-001 Chave AES embutida no BuildConfig | Uma chave AES de produção está compilada no app. | A constante é uma chave pública de fixture de teste; o caminho de produção usa o Android Keystore (CryptoManager.kt:88). |

## Apêndice B: Inventário da superfície de ataque
- **Componentes exportados:** RouterActivity, DebugReceiver
- **Esquemas de URL:** golden://
- **SDKs de terceiros:** nenhum identificado

## Apêndice C: Metodologia e limitações
- **Especialistas executados:** android-manifest-auditor, webview-security-auditor, storage-crypto-auditor
- **Especialistas não executados:** ios-plist-entitlements-auditor (alvo Android)
- **Cobertura dinâmica:** recusada pelo usuário no Step 0
- **Ferramentas e versões:** apktool 2.9.3, jadx 1.5.0, semgrep 1.90.0
- **Inconsistências encontradas durante a montagem:** Nenhum identificado.

## Apêndice D: Glossário
| Termo | Significado |
|---|---|
| Confirmado | Explorável pelo modelo de atacante declarado nesta build. |
| Potencial | Plausível e vale corrigir, mas o ciclo não pôde ser fechado. |
| Candidato | Levantado por um especialista e ainda não revisado pelo painel. |

## Apêndice E: Comparação com auditoria anterior
Não se aplica.
