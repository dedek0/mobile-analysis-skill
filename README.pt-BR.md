<p align="center">
  <img src="assets/hero.svg" alt="Mobile Analysis Skill: 18 agentes especialistas, um orquestrador determinístico e um painel adversarial de exploração para auditorias de segurança de aplicativos mobile Android e iOS" width="900" />
</p>

# Mobile Analysis Skill

[English](README.md) · **Português (BR)**

**Um harness orientado por agentes para auditorias de segurança de aplicativos mobile Android e iOS, alinhado ao OWASP MASVS/MASTG, com orquestrador determinístico e confirmação adversarial de exploração. Roda no Claude Code e no opencode.**

<p align="center">
  <a href="https://github.com/dedek0/mobile-analysis-skill/actions/workflows/ci.yml"><img src="https://github.com/dedek0/mobile-analysis-skill/actions/workflows/ci.yml/badge.svg?branch=main" alt="Status do CI"></a>
  <img src="https://img.shields.io/badge/Claude_Code-Compatible-D97757?logo=anthropic&logoColor=white" alt="Compatível com Claude Code">
  <img src="https://img.shields.io/badge/OpenCode-Compatible-F59E0B" alt="Compatível com OpenCode">
  <img src="https://img.shields.io/badge/Codex-SKILL.md-111827" alt="Compatível com Codex (SKILL.md)">
  <img src="https://img.shields.io/badge/Claude-Skills-8A63D2" alt="Claude Skills">
  <img src="https://img.shields.io/badge/License-MIT-22C55E.svg" alt="Licença MIT">
  <img src="https://img.shields.io/badge/PRs-welcome-F59E0B.svg" alt="PRs bem-vindos">
</p>

Um toolkit completo de avaliação de segurança de aplicativos mobile: uma **Skill** orquestradora, **18 subagentes especialistas**, um **orquestrador determinístico**, um **pré-passo de taint** (Semgrep + FlowDroid + Hermes) e um **painel adversarial de exploração**. Um agente promotor e agentes céticos independentes precisam realmente tentar derrubar o caso um do outro antes que algo possa ser reportado como **Confirmado**. Roda sem alterações no Claude Code e no opencode: a skill é um `SKILL.md` simples, e o repositório entrega os 18 agentes nos formatos dos dois harnesses.

Cobre manifest/plist/entitlements de Android e iOS, armazenamento local e criptografia, análise de taint (origem → sink → sanitizador), WebView/OAuth/OIDC/deep links/clipboard, IPC e ataques de camada de UI no Android, ataques de plataforma no iOS, anti-tamper/resiliência (detecção de root/jailbreak/pinning/debugger/Frida), fraquezas de rede e backend, problemas de supply-chain e de frameworks multiplataforma (Flutter, React Native, Xamarin, Unity, Cordova, KMP) e abuso de lógica de negócio.

> **Esta é uma ferramenta de segurança de uso dual. Leia [Autorização e legal](#autorização-e-legal) antes de rodá-la contra qualquer alvo.**

## Pipeline em resumo

<p align="center">
  <img src="assets/pipeline.svg" alt="Pipeline em resumo: Step 0 autorização, Fase 1 recon, Fase 1b preflight determinístico, Fase 2 especialistas estáticos, Fase 3 confirmação dinâmica opcional, Fase 4 painel adversarial, Fase 5 modelo/render determinístico do relatório (+ narrativas opcionais)" width="1000" />
</p>

O marcador azul é o portão humano de autorização; o verde-água marca scripts determinísticos e o laranja marca agentes LLM. A tabela completa de fases/responsáveis está em [Arquitetura](#arquitetura).

## Início rápido

```bash
git clone https://github.com/dedek0/mobile-analysis-skill.git
cd mobile-analysis-skill
python3 scripts/install.py --target both
```

Antes da primeira auditoria, instale a toolchain base (`apktool`, `jadx`, `aapt2`/`apksigner`, `semgrep`). As ferramentas específicas de stack, dinâmicas e opcionais (recomendadas) estão em [Requisitos](#requisitos-instale-antes-de-rodar); `scripts/preflight.py` falha rápido com o comando de instalação exato para o que o alvo precisar.

Abra uma nova sessão no Claude Code ou no opencode e peça naturalmente:

> Audite este APK em busca de problemas de segurança: `/path/to/app-release.apk`. O app é meu. Faça uma varredura MASVS completa.

O Step 0 pede que você confirme a autorização (app próprio, engagement documentado ou alvo CTF/treinamento) antes que o pipeline toque em qualquer coisa.

**Ir para:** [Instalação](#instalação) · [Requisitos](#requisitos-instale-antes-de-rodar) · [Por que o painel adversarial](#por-que-o-painel-adversarial) · [Arquitetura](#arquitetura) · [Elenco de agentes](#elenco-de-agentes) · [Uso](#uso) · [Exemplo de entregável](#exemplo-de-entregável) · [Perguntas frequentes](#perguntas-frequentes) · [Autorização e legal](#autorização-e-legal) · [Créditos](#créditos)

## O que este fork muda

Este é um fork endurecido e reestruturado de [`harshdhamaniya/mobile-security-skill`](https://github.com/harshdhamaniya/mobile-security-skill). O design original (skill + 18 especialistas + painel promotor/cético) é mantido; as partes que antes viviam na memória do modelo orquestrador agora são **código determinístico**:

- **Orquestrador determinístico** — `orchestrate.py` executa a máquina de estados do pipeline, o ledger de cobertura, a alocação atômica de IDs de achado e a regra de decisão do painel. [Detalhes](#arquitetura).
- **Pré-passo de taint determinístico** — `taint_engine.py` combina Semgrep, FlowDroid e um caminho Hermes/React Native, com um mapa de cobertura TNT-01..20 (`rules/taint-coverage.json`) que expõe classes automatizadas vs manual-only no relatório. [Detalhes](#arquitetura).
- **Pré-passo determinístico de manifest/plist** — `manifest_plist_scan.py` analisa manifests Android decodificados, Info.plist/entitlements/network-security config do iOS e emite leads MAN-*/PLS-* com source refs e avisos de cobertura. [Detalhes](#arquitetura).
- **Pré-passo determinístico de request-signing/crypto** — `request_signing_scan.py` analisa call sites `javax.crypto` Java/Kotlin e cadeias de derivação de chave, sempre grava leads ADV-82/`request_signing` em `findings/request-signing.jsonl` e exige cobertura em full-audit Android. [Detalhes](#arquitetura).
- **Preflight da Fase 1b + playbooks de framework** — fingerprint de stack, roteamento REQUIRED/RECOMMENDED/N/A e ordem de leitura por stack. [Detalhes](#requisitos-instale-antes-de-rodar).
- **Vereditos estruturados do painel** — JSON do promotor/céticos agregado por primazia de evidência, não por contagem de votos. [Detalhes](#por-que-o-painel-adversarial).
- **Pipeline determinístico de relatório** — `build_report_model.py` -> `render_report.py` -> `verify_report.py` + `check_report_parity.py`: HTML + Markdown em EN/PT-BR com âncoras por achado, dashboard, filtros, separação por atribuição, divergências, lacunas de cobertura, cards acionáveis, passos de exploração explícitos e gates de modelo/paridade. [Exemplo](#exemplo-de-entregável).
- **Painel e coleta endurecidos** — arquivos de achado por agente + `collect` atômico, `skeptic-write` validado, gate do painel no `decide`, `reopen`/`revise` com histórico e fingerprint do painel, semântica de severidade para falsos positivos, atribuição de módulos embarcados e cobertura de falha do decompilador.
- **Bundle complementar de scan de bypass de RASP** — um bundle focado em viabilidade de bypass de root/Frida/tamper/pinning. [Detalhes](#bundle-complementar-scan-de-bypass-de-rasp).
- **Bundle complementar de scan de condições de corrida** — candidatos determinísticos de concorrência mais um replay concorrente limitado e opt-in. [Detalhes](#bundle-complementar-scan-de-condições-de-corrida).
- **Bundle complementar de recon de bibliotecas nativas** — inventário ELF, hardening, JNI/fingerprint de vendor e RE direcionado. [Detalhes](#bundle-complementar-recon-de-bibliotecas-nativas).
- **Bundle complementar de auditoria de SDKs** — inventário, atribuição, comportamento, supply chain e lacunas de privacidade por SDK. [Detalhes](#bundle-complementar-auditoria-de-sdks).
- **Bundle complementar de scan de superfície de API** — inventário backend/API derivado do cliente, candidatos de contrato/segredo/confiança e planos de confirmação server-side. [Detalhes](#bundle-complementar-scan-de-superfície-de-api).

Ele foi executado de ponta a ponta contra um APK de treinamento deliberadamente vulnerável — veja [Créditos](#créditos).

## Instalação

O toolkit roda no **Claude Code** e no **opencode**. A skill é um arquivo mais uma pasta `references/`; os 18 especialistas são um arquivo Markdown cada. A única diferença entre os harnesses é o formato do arquivo de agente, e este repositório entrega as duas renderizações.

### Opção A: marketplace de plugins do Claude Code (recomendado para Claude Code)

Adicione o marketplace direto do GitHub e instale o plugin:

```
/plugin marketplace add dedek0/mobile-analysis-skill
/plugin install mobile-analysis-skill@mobile-analysis-skill
```

Ou instale a partir de um clone local e rode `/plugin install <path-to-cloned-repo>` no Claude Code. Isso lê `.claude-plugin/plugin.json` (e `.claude-plugin/marketplace.json`) e disponibiliza a skill e os 18 agentes automaticamente. Consulte a documentação de plugins da sua versão do Claude Code se `/plugin marketplace add` / `/plugin install` não estiver disponível; o método manual abaixo sempre funciona como fallback.

### Opção B: cópia manual (funciona em qualquer versão do Claude Code)

```bash
git clone https://github.com/dedek0/mobile-analysis-skill.git
cd mobile-analysis-skill

mkdir -p ~/.claude/skills/mobile-analysis-skill/scripts ~/.claude/skills/mobile-analysis-skill/rules
cp -r skills/mobile-analysis-skill/. ~/.claude/skills/mobile-analysis-skill/
cp scripts/*.py ~/.claude/skills/mobile-analysis-skill/scripts/
cp -r rules/. ~/.claude/skills/mobile-analysis-skill/rules/
mkdir -p ~/.claude/agents
cp agents/*.md ~/.claude/agents/
```

Reinicie o Claude Code (ou abra uma nova sessão) para que ele carregue a nova skill e os agentes. Para limitar a um projeto em vez de global, copie para `.claude/skills/` e `.claude/agents/` dentro da raiz desse projeto em vez de `~/.claude/`.

Copiar apenas `skills/mobile-analysis-skill` é a instalação quebrada clássica: a skill anuncia `orchestrate.py`, `taint_engine.py` e as regras de taint, mas nunca os entrega. Se você vir "the `scripts/` directory does not exist", foi isso que aconteceu — reinstale com os comandos acima ou com o instalador.

Melhor: o instalador faz a mesma cópia (skill + scripts + rules + agents) e depois verifica se o bundle está completo:

```bash
python3 scripts/install.py --target claude
```

### Opção C: opencode

```bash
git clone https://github.com/dedek0/mobile-analysis-skill.git
cd mobile-analysis-skill
python3 scripts/install.py --target opencode
```

Isso instala a skill em `~/.config/opencode/skills/mobile-analysis-skill/` e os 18 agentes em `~/.config/opencode/agents/`, no formato de agente próprio do opencode (gerado a partir das definições canônicas do Claude Code). Cada bundle instalado é autocontido: os helpers de runtime em `scripts/` e `rules/` são copiados para dentro dele, então `python3 "$SKILL_DIR/scripts/orchestrate.py" ...` funciona a partir do diretório da skill sem precisar do checkout. Abra uma nova sessão do opencode depois e a skill aparece como `mobile-analysis-skill`.

Variações úteis:

```bash
python3 scripts/install.py --target opencode --scope project --project /path/to/your/app  # one project
python3 scripts/install.py --target both                                                  # both harnesses
python3 scripts/install.py --target opencode --dry-run                                    # preview only
```

O instalador sai com código diferente de zero se o bundle resultante não tiver `SKILL.md`, `scripts/orchestrate.py`, `scripts/validate_findings.py` ou `rules/semgrep/mobile-taint.yaml`, então uma regressão de empacotamento falha alto em vez de produzir uma skill que não consegue rodar o próprio pipeline.

Trabalhando dentro deste repositório? Nada para instalar: `opencode.jsonc` aponta o opencode para `skills/` e `.opencode/agents/` contém as definições nativas do opencode, então `opencode` na raiz do repositório já tem o toolkit inteiro.

### Uma instalação, os dois harnesses

`~/.claude/skills/` é um local que o opencode também lê, então uma instalação da skill serve aos dois harnesses; apenas os arquivos de agente diferem. `--target both` faz tudo em uma passada:

```bash
python3 scripts/install.py --target both   # skill (with scripts/ + rules/) + both agent sets
```

### Bundle complementar: scan de bypass de RASP

`skills/rasp-bypass-scan/` é um bundle complementar sobre o pipeline base. Ele transforma um prompt focado como *"faça um scan estático de bypass de RASP neste APK"* (EN: *"run a static RASP bypass scan on this APK"*) em uma verificação direcionada: um pré-passo determinístico de candidatos mais um achado de viabilidade de bypass por família de controle, com o alvo exato de hook/patch e o que refutaria aquilo. Reutiliza o Step 0, o schema de achados, o painel da Fase 4 e os templates de relatório; não adiciona nenhum agente ao elenco de 18.

O bundle base é dependência obrigatória. Instale os dois, lado a lado:

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill rasp-bypass-scan
```

O bundle verifica `../mobile-analysis-skill/SKILL.md` em runtime e para com uma mensagem de instalação clara se o bundle base estiver ausente. Seu pré-passo usa apenas a stdlib e tem self-test próprio:

```bash
python3 skills/rasp-bypass-scan/scripts/rasp_scan.py --self-test
python3 skills/rasp-bypass-scan/scripts/rasp_scan.py <decompiled-dir|apk|ipa> \
    --engagement engagement-<slug>/ --platform auto
```

Veja [`examples/rasp-bypass-scan-walkthrough.md`](examples/rasp-bypass-scan-walkthrough.md) para uma execução de validação reproduzível. O APK de treinamento `tests/apk/vulnbank3.apk` é deliberadamente **não commitado** (`*.apk` é gitignored); obtenha o alvo do [vuln-bank-mobile](https://github.com/Commando-X/vuln-bank-mobile) ou use seu próprio app de treinamento autorizado, coloque-o nesse caminho e siga o walkthrough.

**Para contribuidores:** o mapeamento de permissões de ferramentas Claude Code ↔ opencode agora fica em [CONTRIBUTING.md](CONTRIBUTING.md#tool-grants-how-the-two-harnesses-map).

### Bundle complementar: scan de condições de corrida

`skills/race-condition-scan/` transforma a única linha sobre race conditions em `advanced-attacks.md` Parte F em um fluxo testável. Um pré-passo determinístico (`race_scan.py`, 21 regras incl. JS/TS RCE-18..21) encontra os formatos — endpoint mutante sem idempotência, handler de submit sem guarda, escrita não atômica em prefs/DB, tempestade de refresh de token, conflito de sync offline, TOCTOU de arquivo/provider, gate de segurança assíncrono que falha aberto, ordem do callback biométrico — e o `business-logic-auditor` produz **um achado por fluxo**, não um por grep.

O bundle divide a classe em três camadas: autoritativa no servidor (`RCE-01..05`), local no cliente (`RCE-06..13`, mais regras JS de storage/submit `RCE-18/20/21`) e corrida contra um controle (`RCE-14..17`, mais gate assíncrono JS `RCE-19`). JS decompilado de React Native/Hermes pode ser passado com `--js-target`; visibilidade das camadas (`react-native-hermes`, `flutter`, `il2cpp`, `native`) e camadas invisíveis são registradas em `race-candidates.meta.json`. A camada 1 só pode ser confirmada reenviando o tráfego do próprio usuário, então o bundle traz um probe limitado e dry-run por padrão:

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill race-condition-scan
python3 skills/race-condition-scan/scripts/race_scan.py --self-test
python3 skills/race-condition-scan/scripts/race_probe.py --self-test
python3 skills/race-condition-scan/scripts/race_scan.py <decompiled-dir|apk|ipa> \
    --engagement engagement-<slug>/ --platform auto
```

O probe **se recusa a disparar** se o host da API não casar com a allow-list normalizada do engagement (prefira `- In scope hosts: api.example.com, *.example.com`; `- In scope:` em texto livre é fallback e `- Out of scope:` sempre prevalece), limita a execução a 64 requisições e para de imediato em 429/403/503. Sem essa autorização, o achado da camada 1 continua `potential` com um plano de replay exato. Um 2xx não é double-spend: o efeito colateral precisa se repetir, e só o painel da Fase 4 pode marcá-lo como `confirmed`. Detalhes: [`SKILL.md`](skills/race-condition-scan/SKILL.md), [`concurrency-race.md`](skills/race-condition-scan/references/concurrency-race.md) e [`finding-guide.md`](skills/race-condition-scan/references/finding-guide.md).

### Bundle complementar: recon de bibliotecas nativas

`skills/native-lib-recon/` cobre a classe de artefato que o pipeline base só menciona de passagem: o `.so`. Ele inventaria cada biblioteca ELF e binário Mach-O/universal (soname, sha256, arch/ABI, dedupe entre ABIs), registra hardening (NX, RELRO, BIND_NOW, canary, FORTIFY; PIE/code-signature/encriptação para Mach-O), sinais de load-order (RPATH/RUNPATH relativo/gravável, BIND_NOW/RELRO ausente, DT_NEEDED inesperado), a superfície JNI/símbolos exportados com call sites/registro opcionais via `--code-dir`, strings priorizadas (build paths, toolchain, versões, domínios, licenças) e fingerprints de vendor/stack (Flutter, Unity IL2CPP, RN/Hermes, Xamarin, OpenSSL/BoringSSL, SQLCipher, FFmpeg, SDKs de ads/atribuição/pagamento, packers). O parser é stdlib, então o inventário funciona sem ferramenta extra.

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill native-lib-recon
python3 skills/native-lib-recon/scripts/elf_fingerprint.py --self-test
python3 skills/native-lib-recon/scripts/ghidra_export.py --self-test
python3 skills/native-lib-recon/scripts/elf_fingerprint.py <apk|aab|ipa|decompiled-dir> \
    --engagement engagement-<slug>/ --min-confidence low [--code-dir <decompiled-dir>]
```

Fingerprints e risk tags são **candidatos com evidência**, nunca achados. O papel do bundle é responder "quem escreveu isto, que superfície ele adiciona e vale a pena fazer engenharia reversa" antes de alguém gastar tempo no Ghidra. Bibliotecas empacotadas (Jiagu, Bangcle, Legu, NetEase, SecurityGuard) são reportadas como bloqueadas com a família do protetor; nada de unpacking. A descompilação de funções selecionadas é opt-in e limitada:

```bash
python3 skills/native-lib-recon/scripts/ghidra_export.py --binary <lib.so> --out findings/ghidra \
    --functions Java_com_example_Native_do,Java_com_example_Native_init   # dry run; --run para executar
```

Ghidra ausente é registrado como cobertura degradada, nunca como "nenhum achado". Detalhes: [`SKILL.md`](skills/native-lib-recon/SKILL.md), [`native-libs.md`](skills/native-lib-recon/references/native-libs.md), [`stack-playbooks.md`](skills/native-lib-recon/references/stack-playbooks.md) e [`finding-guide.md`](skills/native-lib-recon/references/finding-guide.md).

### Bundle complementar: auditoria de SDKs

`skills/sdk-audit/` audita os SDKs de terceiros dentro do app, não apenas o app. Ele monta uma **atribuição composta** por SDK — package roots e descritores DEX, componentes do manifesto mesclado e provider authorities, permissões, assets, libs nativas, versões em `META-INF` e domínios de endpoint — com confiança e o artefato exato, e limita evidência indireta (R8 renomeia pacotes) a no máximo medium sem um artefato forte. Também registra superfícies estáticas de init por SDK (`init_surface`: providers/initializers/receivers/services/application, `runs_at_app_start`), faz parse de `PrivacyInfo.xcprivacy`, mapeia permissões do manifest para notas de compliance, limita domínios de infraestrutura compartilhada sem segundo artefato e pode emitir SBOM CycloneDX (`--sbom`) com hook OSV opcional offline/remote (`--osv`). Depois avalia as cinco camadas: integração, comportamento em runtime, supply chain, privacidade/compliance e atribuição.

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill sdk-audit
python3 skills/sdk-audit/scripts/sdk_inventory.py --self-test
python3 skills/sdk-audit/scripts/sdk_inventory.py <apk|aab|ipa|decompiled-dir> \
    --engagement engagement-<slug>/ --min-confidence low [--sbom out.cdx.json] [--osv --osv-mode offline]
```

O inventário é determinístico e stdlib-only. Comportamento (identificadores, localização, contatos, apps instalados, clipboard, endpoints) é atribuído em runtime pelo `dynamic-runtime-verifier` com stack traces, incluindo a **ordem consentimento/ATT**; um hook que não dispara nunca é tratado como ausência. A saída de compliance (Play Data Safety, privacy manifest da Apple, TCF, ATT, LGPD/GDPR/COPPA) é um relatório técnico de lacunas, não aconselhamento jurídico, e uma atribuição de baixa confiança nunca pode carregar CVE. Compõe com o `native-lib-recon` para a camada binária. Detalhes: [`SKILL.md`](skills/sdk-audit/SKILL.md), [`sdk-audit.md`](skills/sdk-audit/references/sdk-audit.md), [`behaviour-playbook.md`](skills/sdk-audit/references/behaviour-playbook.md), [`compliance-playbook.md`](skills/sdk-audit/references/compliance-playbook.md) e [`finding-guide.md`](skills/sdk-audit/references/finding-guide.md).


### Bundle complementar: scan de superfície de API

`skills/api-surface-scan/` mapeia a superfície de backend que o artefato cliente revela e a transforma em candidatos de verificação server-side para o `network-backend-auditor`. É um pré-passo **estático na v1** (zero requisições de rede): inventaria hosts/endpoints de primeira parte, versões de API, protocolos (WS/MQTT/gRPC/SSE), referências GraphQL/OpenAPI, identificadores de nuvem, segredos mascarados com classes de blast radius, parâmetros de identificador de objeto/confiança, caminhos ocultos/legados e superfícies de deep link; classifica ambiente e atribuição primeira parte vs SDK/tracker (com allow-list `--first-party` e `--sdk-inventory` opcional); e registra honestamente warnings de camadas degradadas/invisíveis. Cada linha é um candidato `API-01..20` com source refs e plano de confirmação/refutação — nunca um veredito; o `network-backend-auditor` produz no máximo um achado por causa raiz citando `API-*` + `ADV-*`, e só teste autorizado no escopo mais o painel da Fase 4 confirma.

```bash
python3 scripts/install.py --target opencode --skill mobile-analysis-skill --skill api-surface-scan
python3 skills/api-surface-scan/scripts/surface_scan.py --self-test
python3 skills/api-surface-scan/scripts/surface_scan.py <decompiled-dir|apk|aab|ipa> \
    --engagement engagement-<slug>/ --min-confidence low [--js-target <decompiled-js-dir>] \
    [--sdk-inventory findings/sdk-inventory.jsonl] [--first-party example.com]
```

Escreve `findings/api-surface.{jsonl,md,meta.json}`; registre o pré-passo com `orchestrate.py phase engagement-<slug>/ prepass:api-surface-scan --by scripts/surface_scan.py --meta findings/api-surface.meta.json` (exigido por `validate --coverage` quando o bundle é declarado). Ser dono do APK não autoriza o backend: qualquer checagem ao vivo exige o host na allow-list do escopo e fica com o `dynamic-runtime-verifier`/o usuário. Detalhes: [`SKILL.md`](skills/api-surface-scan/SKILL.md), [`api-surface.md`](skills/api-surface-scan/references/api-surface.md) e [`finding-guide.md`](skills/api-surface-scan/references/finding-guide.md).

## Requisitos (instale antes de rodar)

O pipeline **falha rápido** com uma ferramenta ausente em vez de degradar silenciosamente: `scripts/preflight.py` faz o fingerprint da stack do alvo e se recusa a continuar (código de saída 1, com o comando de instalação exato) quando uma ferramenta exigida por aquela stack não está no `PATH`. Rode como primeiro passo depois da autorização:

```bash
python3 scripts/preflight.py path/to/app.apk --engagement engagement-myapp/ --dynamic none
python3 scripts/preflight.py path/to/app.ipa --engagement engagement-myapp/ --dynamic adb
python3 scripts/preflight.py path/to/app.apk --allow-missing   # deliberately degraded run (recorded in the report)
```

`--dynamic` espelha a decisão do Step 0: com `none`, nenhuma ferramenta de dispositivo é exigida; com `adb`/`adb+mcp`, o trio dinâmico abaixo se torna REQUIRED.

| Ferramenta | Exigida quando | Usada para | Instalação |
|---|---|---|---|
| `apktool` | Qualquer alvo Android | Decodificar o APK: manifest, recursos, smali | <https://apktool.org/> — wrapper script no `PATH` |
| `jadx` | Qualquer alvo Android | Decompilar DEX → Java/Kotlin (entrada do motor de taint) | <https://github.com/skylot/jadx/releases> — descompacte, adicione `bin/` ao `PATH` |
| `aapt2` / `aapt` | Qualquer alvo Android | Manifest binário, badging, identidade do pacote | Android SDK **build-tools**; adicione `build-tools/<ver>/` ao `PATH` |
| `apksigner` | Qualquer alvo Android | Esquema de assinatura + SHA-256 do certificado (identidade do Step 0b) | Android SDK **build-tools** |
| `semgrep` | Qualquer alvo Android | Pré-passo de taint obrigatório sobre o código decompilado | `pip install semgrep` |
| `hbc-decompiler` **ou** `hbc-disassembler` | React Native (**Hermes**) | Ler o bytecode Hermes de `assets/index.android.bundle` — nada mais no toolkit consegue | `python3 -m venv .venv && .venv/bin/pip install hermes-dec` — os CLIs são `hbc-decompiler`/`hbc-disassembler`, **não** um binário chamado `hermes-dec` |
| — | React Native (JSC) | Bundle em JS puro; legível com qualquer ferramenta de texto e semgrep | — |
| `blutter` | Flutter | Recuperar símbolos/strings Dart de `libapp.so` | <https://github.com/worawit/blutter> — compile conforme o README dele (Flutter SDK + toolchain de compilador) |
| — | Cordova/Ionic | A lógica é JS puro em `assets/www/` | — |
| Il2CppDumper | Unity/IL2CPP *(recomendado)* | O DEX é uma casca fina; a lógica do jogo está no IL2CPP nativo | <https://github.com/Perfare/Il2CppDumper> |
| `plutil`, `codesign`, `otool` | iOS (qualquer) | Info.plist, entitlements, Mach-O | macOS Xcode CLT: `xcode-select --install`; rode a Fase 1 em um Mac, ou aceite `--allow-missing` |
| `adb` | Fase dinâmica (`--dynamic` inclui adb) | `run-as`, intents, consultas a providers, logcat | Android SDK **platform-tools** no `PATH` |
| `frida` / `frida-tools` | Fase dinâmica (`--dynamic` inclui adb) | Hooks em runtime, tentativas de bypass de pinning | `pip install frida-tools` |
| `objection` | Fase dinâmica (`--dynamic` inclui adb) | Exploração empacotada em runtime | `pip install objection` |

`--allow-missing` transforma o gate em uma execução deliberadamente degradada: o relatório divulga o que não pôde ser verificado. React Native (JSC) e Cordova/Ionic não precisam de ferramenta extra de stack além da base Android, porque a lógica deles é JavaScript puro que o Semgrep lê diretamente.

### Opcionais (recomendados, nunca bloqueiam a execução)

| Ferramenta | Usada para | Instalação |
|---|---|---|
| `trufflehog` / `gitleaks` | Varredura de segredos no código decompilado e no bundle JS | `pip install trufflehog` ou `go install github.com/zricethezav/gitleaks/v8@latest` |
| `osv-scanner` | CVEs de dependências (supply-chain) | `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest` |
| **FlowDroid** (jar `soot-infoflow-cmd`) | Taint interprocedural sólido para Android | defina `FLOWDROID_JAR` + `ANDROID_PLATFORMS` (veja `rules/flowdroid/README.md`) |
| `mitmproxy` ou Burp Suite | Interceptação TLS para confirmar pinning/cleartext | `pip install mitmproxy` |
| `readelf` / `objdump` / `llvm-readelf` | Headers, seções e símbolos ELF do `native-lib-recon` | binutils ou LLVM (opcional: o parser do bundle é stdlib) |
| `nm` / `llvm-nm` | Listagem/demangling de símbolos ELF | binutils ou LLVM (opcional) |
| `rabin2` | Inspeção/strings de binários ELF | instale radare2 ou rizin (opcional) |
| Ghidra `analyzeHeadless` | Descompilação de funções selecionadas do `native-lib-recon` | instale Ghidra, defina `GHIDRA_HOME` ou adicione `<ghidra>/support` ao `PATH` (opcional) |
| Il2CppDumper | Metadados Unity IL2CPP → dump C# | <https://github.com/Perfare/Il2CppDumper> (opcional, recomendado para Unity) |
| CodeQL | Dataflow mais profundo para Java/Kotlin/Swift/ObjC/JS | setup mais pesado; Semgrep é o padrão |

Variáveis de ambiente que o motor de taint lê:

- `FLOWDROID_JAR` — caminho para `soot-infoflow-cmd-*-jar-with-dependencies.jar`
- `ANDROID_PLATFORMS` — um diretório de arquivos `android-<api>/android.jar` (ex.: de `sdkmanager --install "platforms;android-33"`)

Verifique o que está disponível no seu ambiente a qualquer momento:

```bash
python3 scripts/preflight.py path/to/app.apk   # stack fingerprint + REQUIRED-tool gate
python3 scripts/taint_engine.py check          # taint-engine availability only
```

## Por que o painel adversarial

Análise estática, humana ou de IA, reporta demais. Um hit de grep para `addJavascriptInterface` ou um `FLAG_IMMUTABLE` ausente é um *candidato*, não uma vulnerabilidade confirmada, até alguém verificar se um sanitizador em outro ponto do caminho já fecha aquilo, se o modelo de atacante é realmente o que se afirma e se um padrão de plataforma na versão de SDK em escopo já mitiga o problema. A maioria das ferramentas de "IA encontra bugs" para na fase de candidato e chama aquilo de relatório.

Esta skill não. Todo achado que importa passa pelo `exploit-verifier-prosecutor`, que constrói o caso de explorabilidade mais forte *honesto* que consegue. Depois, 2–3 instâncias independentes de `exploitability-skeptic`, cada uma instruída explicitamente a reler o código e tentar de verdade refutar o caso em vez de carimbar, têm sua vez. Um achado só chega a **Confirmado** se as tentativas de refutação dos céticos falharem por mérito próprio. A regra de decisão está em [`references/severity-rating.md`](skills/mobile-analysis-skill/references/severity-rating.md) e é *codificada* por `scripts/orchestrate.py decide`; [`examples/sample-walkthrough.md`](examples/sample-walkthrough.md) tem um exemplo narrado.

## Arquitetura

| Etapa | O que acontece | Quem / o quê |
|---|---|---|
| **Step 0** | Autorização e escopo (portão rígido) | você, registrado por `orchestrate.py authorize` |
| **Fase 1** | Recon e triagem da superfície de ataque | `mobile-recon-triage` |
| **Fase 1b** | Fingerprint de stack, gate de ferramentas e roteamento de especialistas | `scripts/preflight.py` |
| **Fase 2** | Especialistas estáticos, em paralelo, roteados pela Fase 1b | o subconjunto aplicável dos 13 |
| **Fase 3** | Confirmação dinâmica (só se houver dispositivo/MCP disponível) | `dynamic-runtime-verifier` |
| **Fase 4** | Painel adversarial de exploração | promotor + 2–3 céticos, conduzidos por `orchestrate.py` |
| **Fase 5** | Modelo + render determinísticos do relatório, lotes de narrativa opcionais | `build_report_model.py` + `render_report.py` (+ narrativas do `report-synthesizer`) |

O LLM ainda cria os subagentes (só um harness vivo consegue fazer isso). Tudo o que *pode* ser determinístico é empurrado para scripts, para ser reproduzível e não poder ser pulado por um orquestrador desatento.

### Orquestrador determinístico (`scripts/orchestrate.py`)

```bash
python3 scripts/orchestrate.py authorize engagement-<slug>/ --basis own-app --target <app> --detail "<the user's words>" --dynamic none
python3 scripts/orchestrate.py status|phase|claim|collect|dedup|merge|shortcut|under-review|next|skeptic-write|check-panel|decide|reopen|revise|panel-status|consolidate|validate ...
python3 scripts/orchestrate.py --self-test
```

<details>
<summary><strong>CLI completa do orquestrador</strong></summary>

```bash
python3 scripts/orchestrate.py authorize engagement-<slug>/ --basis own-app --target <app> --detail "<the user's words>" --dynamic none   # record Step 0
python3 scripts/orchestrate.py status      engagement-<slug>/                 # pipeline state + panel queue
python3 scripts/orchestrate.py phase      engagement-<slug>/ preflight --done --by scripts/preflight.py   # coverage ledger
python3 scripts/orchestrate.py claim       engagement-<slug>/ AND-ADV --count 10 --for network-backend-auditor  # one range per specialist
python3 scripts/orchestrate.py collect     engagement-<slug>/                 # validate findings/by-agent/*.jsonl and merge into findings.jsonl atomically
python3 scripts/orchestrate.py dedup       engagement-<slug>/                 # merge candidates by fingerprint
python3 scripts/orchestrate.py merge       engagement-<slug>/ <canonical-id> <dup-id>... --reason "<why>"  # near-duplicates the fingerprint missed
python3 scripts/orchestrate.py shortcut    engagement-<slug>/ <low-id>... --reason "<why>"  # low/info straight to informational
python3 scripts/orchestrate.py under-review engagement-<slug>/ <finding_id>  # candidate -> under-review (auto-runs dedup)
python3 scripts/orchestrate.py next        engagement-<slug>/ --ids           # deterministic panel queue
python3 scripts/orchestrate.py skeptic-write engagement-<slug>/ <finding_id> --label <L> --verdict stands|refuted --reason "<...>" --checked "<...>" [--well-evidenced] [--closes-path true|false] [--force]  # escritor validado e atômico de veredito
python3 scripts/orchestrate.py check-panel engagement-<slug>/ <finding_id> [--min N]  # validate verdict files before decide
python3 scripts/orchestrate.py decide      engagement-<slug>/ <finding_id>    # apply the decision rule (mesmo portão do painel; recusa painel inválido/incompleto)
python3 scripts/orchestrate.py reopen      engagement-<slug>/ <finding_id> --reason "<why>"  # terminal -> under-review, histórico registrado
python3 scripts/orchestrate.py revise      engagement-<slug>/ <finding_id> [--severity X] --reason "<why>"  # revisa severidade/motivo terminal
python3 scripts/orchestrate.py panel-status engagement-<slug>/ [--json]       # inventário de painéis pendentes/válidos/inválidos
python3 scripts/orchestrate.py consolidate engagement-<slug>/ <finding_id>   # prosecutor + skeptics + decision
python3 scripts/orchestrate.py validate    engagement-<slug>/ --coverage      # pipeline invariants + coverage gate
python3 scripts/orchestrate.py --self-test                                    # decision-rule + coverage self-tests
```

</details>

`authorize` grava o registro do Step 0 (`scope.md`, incluindo `Coverage: full-audit | targeted-check`); os comandos mutantes (`claim`, `collect`, `dedup`, `merge`, `shortcut`, `under-review`, `skeptic-write`, `decide`, `reopen`, `revise`, `consolidate`, `phase`) se recusam a rodar sem um registro válido — `status`, `next` e `check-panel` são somente leitura e isentos — e `validate` conta um registro ausente ou inválido como problema.

Especialistas nunca acrescentam ao `findings.jsonl` compartilhado em paralelo: cada um grava só o próprio arquivo `findings/by-agent/<agent-id>.jsonl`. O `collect` valida cada linha contra o `finding-schema.md`, checa colisões de `finding_id` entre arquivos por agente, `findings.jsonl` existente e `reservations.jsonl`, reporta registros malformados com `agent/file/line` (sem mesclá-los, enquanto os válidos são mesclados), e acrescenta ao `findings.jsonl` atomicamente sob lock, idempotente por `finding_id`. O `dynamic-runtime-verifier` grava cópias atualizadas de achados existentes no próprio arquivo; o `collect` une `evidence` e `reproduction_dynamic` de forma idempotente.

O preflight também detecta módulos embarcados/secundários (módulos de feature do AAB, bundles RN/Hermes/JS secundários, apps ou raízes web em `assets/`, extensões iOS) e os grava em `preflight.json` e `target-profile.md`. Depois do recon o orquestrador pergunta ao usuário se achados de cada módulo contam como achados do artefato ou são reportados separadamente, registra a decisão em `scope.md`, e os achados carregam o campo estruturado `attribution: {owner, module, package, version, source}` (issue #67); o relatório agrupa e rotula achados first-party vs de módulo embarcado e declara a decisão de escopo.

A cobertura de falha do decompilador é registrada com `scripts/decompile_coverage.py <decompiled-src-dir> engagement-<slug>/`; classes citadas com métodos pulados recebem `W-DECOMPILE`, badge no relatório e fallback limitado jadx/smali (issue #83).

A cobertura de request-signing / crypto anti-tamper (issue #149) é registrada com `scripts/request_signing_scan.py <decompiled-src-dir|apk|aab|ipa> --engagement engagement-<slug>/`; ele sempre grava `findings/request-signing.jsonl` (mesmo vazio) mais `.md`/`.meta.json` com leads ADV-82 `hmac_call_site`/`key_derivation`/`cipher_call_site`/`signature_verify_site`, source refs exatas e `control_family: "request_signing"`. Registre com `orchestrate.py phase <engagement> prepass:request-signing --by scripts/request_signing_scan.py --meta findings/request-signing.meta.json`; o gate de cobertura de full-audit Android exige a linha e hash de meta fresco. Achados compartilham `control_family` para guiar um `merge` explícito de call sites irmãos em uma causa raiz; `dedup` nunca mescla só por esse campo.

Pre-passes de bundles complementares são registrados com `orchestrate.py phase <engagement> prepass:<bundle> --by scripts/<script>.py --meta <meta.json>`; `coverage-summary.json`/a atestação do relatório mostram `input_mode`, contagens e warnings, e `validate --coverage` acusa pre-passes ausentes ou obsoletos de bundles declarados (issue #68).

Achados terminais não ficam travados para sempre: `reopen` move um de volta para `under-review` (limpando `final_severity`/`final_rating_reason`) para permitir nova decisão com um cético tardio ou premissa corrigida, e `revise` altera `final_severity`/`final_rating_reason` com motivo explícito. Toda transição (decide/shortcut/under-review/reopen/revise) é acrescentada a `findings/history.jsonl`. O `decide` guarda um `panel_fingerprint` (sha256 + mtime dos JSONs de promotor/céticos); se algum arquivo de veredito mudar depois, `validate` falha e exige reopen + nova decisão. `severity_initial` nunca é modificado.

Dois gates mantêm um engagement honesto sobre o que realmente rodou (issue #13):

- `phase` acrescenta a `findings/phases.jsonl`, o ledger de cobertura. Registre cada fase ao terminar (`recon-triage --by mobile-recon-triage`, `preflight --by scripts/preflight.py`, `taint-prepass --by scripts/taint_engine.py`, uma entrada `specialists --by <agent-id>` por especialista REQUIRED, `dynamic --by dynamic-runtime-verifier`). O `decide`/`shortcut` registra `panel --by orchestrator` automaticamente só quando todo achado está terminal com painel válido (ou shortcut low/info registrado) e `next` não tem nada pendente; `phase panel --done` recusa caso contrário. `panel-status [--json]` inventaria cada achado como `pending`/`valid`/`invalid`/`shortcut`/`merged`. Registre `report --by orchestrator` só depois que `render_report.py` + `verify_report.py` passarem (o gate de `phase report --done` recusa relatório que não casa com `report-model.json`).
- `validate --coverage` falha um engagement `full-audit` cujo ledger não tenha Fase 1/1b/taint-prepass, a linha `prepass:manifest-plist` quando `preflight.json` reporta Android/iOS, a linha `prepass:request-signing` para Android, qualquer especialista REQUIRED da tabela de roteamento de `preflight.json`, a linha `panel` da Fase 4, ou (quando já existem arquivos de relatório) a linha `report` da Fase 5 — e também falha enquanto houver candidato pendente ou painel terminal inválido. Uma linha `report` ausente é apenas um aviso antes de o relatório ser renderizado. Também avisa sobre achados escritos pelo orquestrador, preflights `--allow-missing` e fases dinâmicas não registradas. `decision_summary.py` renderiza o mesmo ledger em `findings/coverage-summary.json`, que o relatório mostra como uma tabela de **atestação de cobertura** por fase (`done` / `missing` / `skipped-declined` / `degraded`), idêntica nos dois idiomas e verificada por `check_report_parity.py`.

`under-review` também roda `dedup` automaticamente quando o ledger não tem entrada de dedup, então o painel nunca começa com achados não deduplicados.

`skeptic-write` é o escritor único e validado dos vereditos de cético: grava `.md` + `.json` atomicamente sob um lock exclusivo de label, recusa um label existente a menos que `--force` seja passado (guardando os arquivos antigos como `*.bak`) e impõe o schema exato por veredito — `stands` omite `well_evidenced`, com `closes_path: null` e `checked` não vazio; `refuted` traz `well_evidenced` booleano e `closes_path` booleano|null conforme a regra de avaliação. `check-panel`/`decide` normalizam diferenças triviais (ex.: `stands` com `closes_path: false`) com aviso e ainda rejeitam vereditos contraditórios (ex.: `stands` com `closes_path: true`).

O `validate_findings.py` também faz lint de consistência CVSS (issue #81): `E-CVSS-BAND` quando a faixa base CVSS difere de `severity_initial`/`final_severity` em uma faixa ou mais, e `E-CVSS-MODEL` quando `attacker_model` contradiz as métricas AV/PR do vetor (ex.: `local-root` com `AV:N`). O `decision_summary.py` expõe esses flags por linha (`cvss_band`/`cvss_flags`) para o relatório; as severidades gravadas nunca são alteradas.

`decide` lê os vereditos estruturados em `exploitation/`:

- `exploitation/<id>.prosecutor.json` — `{finding_id, proposed_severity, attacker_model, static_unambiguous}`
- `exploitation/<id>.skeptic-<label>.json` — schema exato por veredito acima

e aplica `severity-rating.md` mecanicamente (ex.: um `refuted` bem evidenciado vence uma maioria de `stands`; `critical`/`high` exige três passagens de céticos; ambiguidade nunca arredonda para `Confirmado`). Falsos positivos mantêm `final_severity` apenas como `severity_if_real` hipotética (issue #84); o `decision_summary.py` os exclui das contagens/distribuição/ranking de severidade e o relatório os lista só no Apêndice A com o fato que os refutou.

### Motor de taint (`scripts/taint_engine.py`)

```bash
python3 scripts/taint_engine.py check
python3 scripts/taint_engine.py scan <decompiled-src-dir> engagement-<slug>/ --engines semgrep,flowdroid --apk app.apk
python3 scripts/taint_engine.py scan <decompiled-src-dir> engagement-<slug>/ --hermes <apk>/assets/index.android.bundle
python3 scripts/taint_engine.py scan <decompiled-src-dir> engagement-<slug>/ --engines semgrep --js-target <decompiled-js-dir>
python3 scripts/taint_engine.py --self-test
```

Ele escreve traces reproduzíveis em `findings/taint.jsonl` (cada um com id de regra, id de referência, plataforma e localização de origem/sink) que o `taint-flow-analyst` depois verifica. É um **gerador de candidatos**, não um veredito: o taint do Semgrep é em grande parte intraprocedural, o FlowDroid cobre interprocedural/lifecycle/aliasing quando configurado, e o caminho Hermes decompila bundles React Native (`hbc-decompiler`) e roda tanto regras JS do Semgrep quanto um extrator determinístico de padrões (endpoints, headers de auth, chaves de armazenamento sensíveis, payloads SSRF, segredos embutidos).

## Elenco de agentes

| Agente | Fase | Documento(s) de referência em que se baseia |
|---|---|---|
| [`mobile-recon-triage`](agents/mobile-recon-triage.md) | 1 | Constrói o mapa de superfície de ataque que todos os outros agentes usam |
| *(determinístico)* [`scripts/preflight.py`](scripts/preflight.py) | 1b | Fingerprint de stack + gate de ferramentas REQUIRED + roteamento de especialistas; especialistas multiplataforma recebem adicionalmente a seção correspondente de [`framework-playbooks.md`](skills/mobile-analysis-skill/references/framework-playbooks.md) (bundle Hermes, snapshot Flutter, `assets/www`, IL2CPP) |
| [`android-manifest-auditor`](agents/android-manifest-auditor.md) | 2 | [`manifest-plist.md`](skills/mobile-analysis-skill/references/manifest-plist.md) Parte A (MAN-01..21) |
| [`ios-plist-entitlements-auditor`](agents/ios-plist-entitlements-auditor.md) | 2 | [`manifest-plist.md`](skills/mobile-analysis-skill/references/manifest-plist.md) Parte B (PLS-01..18) |
| [`storage-crypto-auditor`](agents/storage-crypto-auditor.md) | 2 | [`storage-crypto.md`](skills/mobile-analysis-skill/references/storage-crypto.md) (STO-*, CRY-*) |
| [`taint-flow-analyst`](agents/taint-flow-analyst.md) | 2 | [`taint-analysis.md`](skills/mobile-analysis-skill/references/taint-analysis.md) (TNT-01..20) |
| [`webview-security-auditor`](agents/webview-security-auditor.md) | 2 | [`clipboard-webview-oauth.md`](skills/mobile-analysis-skill/references/clipboard-webview-oauth.md) Parte B (WEB-*) |
| [`oauth-oidc-auditor`](agents/oauth-oidc-auditor.md) | 2 | [`clipboard-webview-oauth.md`](skills/mobile-analysis-skill/references/clipboard-webview-oauth.md) Parte C (OAU-01..33) |
| [`deeplink-clipboard-auditor`](agents/deeplink-clipboard-auditor.md) | 2 | [`clipboard-webview-oauth.md`](skills/mobile-analysis-skill/references/clipboard-webview-oauth.md) Parte A, Parte D (CLP-*, DLK-*) |
| [`android-ipc-ui-auditor`](agents/android-ipc-ui-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte A (ADV-01..31) |
| [`ios-platform-attack-auditor`](agents/ios-platform-attack-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte B (ADV-40..57) |
| [`resilience-anti-tamper-auditor`](agents/resilience-anti-tamper-auditor.md) | 2/3 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte C (ADV-60..72) |
| [`network-backend-auditor`](agents/network-backend-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte D (ADV-80..90) |
| [`supply-chain-framework-auditor`](agents/supply-chain-framework-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte E (ADV-100..110) |
| [`business-logic-auditor`](agents/business-logic-auditor.md) | 2 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte F (+ [`concurrency-race.md`](skills/race-condition-scan/references/concurrency-race.md) RCE-01..21 do bundle, quando instalado) |
| [`dynamic-runtime-verifier`](agents/dynamic-runtime-verifier.md) | 3 | [`advanced-attacks.md`](skills/mobile-analysis-skill/references/advanced-attacks.md) Parte G + passos de confirmação dinâmica de cada documento |
| [`exploit-verifier-prosecutor`](agents/exploit-verifier-prosecutor.md) | 4 | [`severity-rating.md`](skills/mobile-analysis-skill/references/severity-rating.md) |
| [`exploitability-skeptic`](agents/exploitability-skeptic.md) | 4 | [`severity-rating.md`](skills/mobile-analysis-skill/references/severity-rating.md) |
| [`report-synthesizer`](agents/report-synthesizer.md) | 5 | Escritor opcional de narrativas (`report/narrative/<id>.json`) + orquestração de render/paridade; o renderer determinístico consome [`report-model.json`](scripts/build_report_model.py) e os blocos/labels em [`report-template.md`](skills/mobile-analysis-skill/references/report-template.md), [`report-template.html`](skills/mobile-analysis-skill/references/report-template.html) e [`report-i18n.md`](skills/mobile-analysis-skill/references/report-i18n.md) |

Todo agente especialista recebe `Read, Grep, Glob, Bash, Write`: o suficiente para decompilar, fazer grep e instrumentar, nunca `Edit` irrestrito no código do alvo. O promotor, os céticos e o sintetizador de relatório são deliberadamente limitados a `Read`/`Grep`/`Glob`/`Write` apenas (sem `Bash`). Eles julgam a partir de evidências que os especialistas já reuniram em vez de gerar novas evidências unilateralmente; se precisarem de mais, dizem isso e o orquestrador volta a um especialista. O entregável HTML do renderer determinístico é navegável, filtrável e seguro para impressão offline: âncoras por achado, cross-links, dashboard, hierarquia de severidade e os passos de exploração provados pelo painel vêm todos de dados que o pipeline já registrou. Uma aba Home de resumo mais abas por severidade fornecem navegação progressiva, e um pequeno script inline apenas troca abas e filtra a tabela de achados; o relatório continua usável com JavaScript desabilitado, e nenhum CDN, fonte externa ou script externo é carregado.

## Layout do repositório

```
mobile-analysis-skill/
├── README.md                              # this file (EN)
├── README.pt-BR.md                        # Portuguese (BR) mirror
├── CONTRIBUTING.md                        # contributor workflow, agent format, tool-grant mapping
├── LICENSE                                # MIT
├── .claude-plugin/
│   ├── plugin.json                        # plugin manifest (optional install path)
│   └── marketplace.json                   # Claude Code marketplace entry
├── opencode.jsonc                         # opencode config: points at skills/
├── .opencode/agents/                      # 18 agents in opencode format (generated)
├── .github/workflows/ci.yml               # todos os self-tests + tests/test_regressions.py + 5 verificações de bundle instalado
├── agents/                                # 18 subagent definitions (canonical, Claude Code format)
├── assets/
│   ├── hero.svg
│   └── pipeline.svg                       # Step 0 -> Phase 5 at a glance
├── rules/
│   ├── semgrep/mobile-taint.yaml          # Semgrep taint rules (Android/iOS/JS)
│   └── flowdroid/                         # SourcesAndSinks.txt + setup notes
├── skills/
│   ├── mobile-analysis-skill/
│   │   ├── SKILL.md                       # the orchestrating skill (read this first)
│   │   └── references/
│   │       ├── taint-analysis.md          # source → sink → sanitizer methodology
│   │       ├── advanced-attacks.md        # ADV-01..110 attack classes, both platforms
│   │       ├── clipboard-webview-oauth.md # CLP/WEB/OAU/DLK checklists
│   │       ├── manifest-plist.md          # MAN-*/PLS-* checklists
│   │       ├── storage-crypto.md          # STO-*/CRY-* checklists
│   │       ├── framework-playbooks.md     # per-stack addenda: Hermes, Flutter, assets/www, IL2CPP
│   │       ├── finding-schema.md          # the JSON shape every agent writes
│   │       ├── severity-rating.md         # the adversarial confirmation decision rule
│   │       ├── report-template.md / .html # blocos/skeletons consumidos por render_report.py (EN + PT-BR; âncoras, print-safe)
│   │       └── report-i18n.md             # EN / PT-BR labels, enum translations, glossary
│   ├── rasp-bypass-scan/
│       ├── SKILL.md                       # targeted RASP-bypass entry point
│       ├── references/
│       │   ├── rasp-bypass-playbook.md    # control family -> bypass hypothesis -> hook/patch target
│       │   ├── finding-guide.md           # one finding per family, IDs and severity posture
│       │   └── raspilot-mapping.md        # control family -> dynamic check -> ADV mapping
│       └── scripts/
│           ├── rasp_scan.py               # deterministic candidate pre-pass
│           └── rasp_scan_rules.json       # 51 static rules
│   ├── race-condition-scan/
│       ├── SKILL.md                       # targeted concurrency/race entry point
│       ├── references/
│       │   ├── concurrency-race.md        # RCE-01..21 por tier -> confirmação -> refutação
│       │   └── finding-guide.md           # one finding per flow, IDs, severity, evidence
│       └── scripts/
│           ├── race_scan.py               # deterministic candidate pre-pass
│           ├── race_scan_rules.json       # 21 regras de concorrência (incl. JS/TS RCE-18..21)
│           └── race_probe.py              # bounded, dry-run-first concurrent replay
│   ├── native-lib-recon/
│       ├── SKILL.md                       # targeted native-library entry point
│       ├── references/
│       │   ├── native-libs.md             # ELF-01..22 by area -> confirmation -> refutation
│       │   ├── stack-playbooks.md         # Flutter/Unity/RN/Xamarin/C++/packed decision tree
│       │   └── finding-guide.md           # one finding per library per problem class
│       └── scripts/
│           ├── elf_fingerprint.py         # inventário stdlib ELF/Mach-O, load-order e call-sites JNI
│           ├── elf_rules.json             # 25 fingerprints + 9 risk signals
│           └── ghidra_export.py           # opt-in selected-function Ghidra export
│   └── sdk-audit/
│       ├── SKILL.md                       # targeted third-party SDK entry point
│       ├── references/
│       │   ├── sdk-audit.md               # SDK-01..21 by layer -> confirmation -> refutation
│       │   ├── behaviour-playbook.md      # runtime attribution, data sources, consent ordering
│       │   ├── compliance-playbook.md     # Data Safety / privacy manifest / TCF / ATT gaps
│       │   └── finding-guide.md           # one finding per SDK per problem class
│       └── scripts/
│           ├── sdk_inventory.py           # deterministic SDK inventory/attribution pre-pass
│           └── sdk_rules.json             # 29 composite SDK fingerprints
├── scripts/
│   ├── orchestrate.py                     # deterministic pipeline state machine + decision rule
│   ├── preflight.py                       # Phase 1b stack fingerprint + tool gate + routing
│   ├── taint_engine.py                    # Semgrep / FlowDroid / Hermes taint pre-pass
│   ├── validate_findings.py               # findings.jsonl contract check (warns only)
│   ├── cvss31.py                          # CVSS 3.1 base score from a finding's vector
│   ├── decision_summary.py                # writes findings/decision-summary.json (+ distinct/merged counts) for the report pipeline
│   ├── build_report_model.py              # findings/report-model.json determinístico (contagens, transcripts, flags, frescor; issue #62)
│   ├── make_evidence.py                   # excerpt determinístico de source_ref + manifesto SHA-256 (issue #65)
│   ├── decompile_coverage.py              # taxa de falha do jadx + pacotes afetados (issue #83)
│   ├── request_signing_scan.py            # pré-passo de request-signing / crypto anti-tamper (issue #149)
│   ├── render_report.py                   # render determinístico dos quatro arquivos a partir do report-model.json (issue #64)
│   ├── verify_report.py                   # verifica relatórios contra report-model.json (contagens, IDs, cards, CVSS; issue #66)
│   ├── prompt_builder.py                  # prompt de spawn com caminhos absolutos e range de IDs (issue #71)
│   ├── narrative_batch.py                 # lotes de narrativa com orçamento + cache por transcript/decisão (issue #85 M3)
│   ├── check_report_parity.py             # EN vs PT-BR report parity check
│   ├── install.py                         # install the toolkit into claude / opencode
│   └── sync_opencode_agents.py            # regenerate .opencode/agents/ from agents/
├── examples/
│   ├── sample-walkthrough.md              # one finding traced through the whole pipeline, narrated
│   ├── prompts.md                         # copy-paste prompt library for every use case
│   └── rasp-bypass-scan-walkthrough.md    # reproducible RASP-bypass validation run
└── tests/                                 # APKs locais de treinamento + fixtures + suíte de regressão
    ├── apk/vulnbank3.apk                  # NÃO commitado (*.apk é gitignored); veja Créditos
    ├── test_regressions.py                # suíte offline de regressão do hardening de painel/relatório
    └── fixtures/golden-report/            # relatório golden EN/PT-BR usado pelo self-test de paridade
```

`agents/*.md` é a única fonte de verdade para os 18 especialistas. `.opencode/agents/*.md` é gerado a partir dele por `scripts/sync_opencode_agents.py` (rode depois de editar um agente; `--check` falha se as cópias geradas divergirem). Nunca edite as cópias geradas à mão. Detalhes para contribuidores estão em [`CONTRIBUTING.md`](CONTRIBUTING.md).

A árvore acima é o checkout do código-fonte. Um bundle **instalado** é autocontido por design: `scripts/` (todos os helpers de runtime exceto `install.py` e `sync_opencode_agents.py`) e `rules/` são copiados ao lado de `SKILL.md`, então a skill consegue rodar o próprio pipeline sem o checkout. O instalador verifica isso e sai com código diferente de zero se faltar qualquer peça. O diretório `tests/apk/` é deliberadamente local: `*.apk` é gitignored, então um clone novo não tem APK de treinamento até você obter um.

### Verificando um engagement

```bash
python3 scripts/validate_findings.py engagement-<slug>/   # contract check (warns only)
python3 scripts/validate_findings.py engagement-<slug>/ --fix-paths  # normalize evidence paths under findings/
python3 scripts/validate_findings.py --self-test          # check the validator itself
python3 scripts/orchestrate.py status engagement-<slug>/  # pipeline state
python3 scripts/orchestrate.py validate engagement-<slug>/ # panel invariants
python3 scripts/decision_summary.py engagement-<slug>/    # resumos de decisão/cobertura para o relatório
python3 scripts/build_report_model.py engagement-<slug>/  # findings/report-model.json determinístico
python3 scripts/render_report.py engagement-<slug>/       # quatro arquivos de relatório (EN/PT-BR MD+HTML)
python3 scripts/verify_report.py engagement-<slug>/report/ --against-model engagement-<slug>/findings/report-model.json
python3 scripts/check_report_parity.py engagement-<slug>/report/  # precisa imprimir OK
python3 scripts/decompile_coverage.py <decompiled-src-dir> engagement-<slug>/  # cobertura de falha do jadx
python3 scripts/request_signing_scan.py <decompiled-src-dir|apk|aab|ipa> --engagement engagement-<slug>/  # leads ADV-82 crypto
python3 scripts/cvss31.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8 (critical)
```

O CI (`.github/workflows/ci.yml`) roda o `--self-test` de cada script de runtime — validador, lint de frontmatter + instalador, orquestrador, decision summary, report model/render/verify/parity, helper de evidência, prompt builder, lotes de narrativa, decompile coverage, preflight, motor de taint, os lints de referência/docs e o pré-passo de cada bundle registrado — mais `tests/test_regressions.py`, `tests/test_evals.py` (fixtures sintéticas de avaliação de detecção) e os self-tests das ferramentas, e depois instala cada bundle registrado em `scripts/bundles.py` ao lado do bundle base e roda seus self-tests. Engagements reais são gitignored e não entram no CI.

## Uso

Uma vez instalada, basta pedir naturalmente. A descrição da skill foi escrita para disparar com intenção de auditoria de segurança mobile. Alguns prompts centrais:

**Auditoria completa**

```
Audit this APK for security issues: /path/to/app-release.apk
I own this app. Full MASVS sweep.
```

**Checagem rápida direcionada**

```
Does this Android app actually pin its certificates, or is the
pinning trivially bypassable? It's my own app. Here's the APK.
```

**Confirme um achado que você já tem**

```
I think this Android app's deep link can trigger a payment with no confirmation.
Can you confirm whether that's actually exploitable?
```

**Alvo CTF / treinamento**

```
Audit this deliberately vulnerable training APK. Full sweep.
I want to see how many of the known-intentional bugs get confirmed vs. flagged potential.
```

**Mais exemplos**: [`examples/prompts.md`](examples/prompts.md) tem a biblioteca completa (prompts específicos de framework, pedidos dinâmicos/com dispositivo conectado, alvos CTF, reteste após correção, dicas de formulação).

### Exemplo de entregável

Uma fixture golden versionada mostra a saída real do relatório sem rodar uma auditoria:

- [HTML em inglês](tests/fixtures/golden-report/final-report.en.html) · [HTML em português](tests/fixtures/golden-report/final-report.pt-BR.html)
- [Markdown em inglês](tests/fixtures/golden-report/final-report.en.md) · [Markdown em português](tests/fixtures/golden-report/final-report.pt-BR.md)
- [O que a fixture fixa](tests/fixtures/golden-report/README.md)

O HTML é totalmente autocontido e abre localmente sem servidor nem rede. Uma aba Home de resumo mais abas por severidade e um pequeno script inline fornecem navegação progressiva e filtro da tabela de achados; tudo é legível e imprimível sem JavaScript. É também o que torna o relatório imprimível/seguro para PDF.

**Saída** (em `engagement-<slug>/`):

- `scope.md`, `preflight.json`, `target-profile.md` — registro de autorização/cobertura, roteamento de stack/ferramentas, mapa da superfície de ataque.
- `findings/findings.jsonl`, `findings/by-agent/<agent-id>.jsonl`, `findings/taint.jsonl`, `findings/history.jsonl` — achados mesclados (a partir dos arquivos por agente), saídas por especialista, traces de taint/Hermes e histórico de decisões.
- `findings/decision-summary.json`, `findings/coverage-summary.json`, `findings/report-model.json`, `findings/decompile-coverage.json` — resumos determinísticos de decisão/cobertura/modelo de relatório e cobertura de falha do decompilador.
- `exploitation/<id>.md` + `*.prosecutor.json` / `*.skeptic-*.json` — transcrição do painel e vereditos legíveis por máquina.
- `report/final-report.{en,pt-BR}.{html,md}` + opcionais `report/narrative/*.json` — o entregável. O HTML é tabulado, navegável e filtrável: Home de resumo + abas de severidade, dashboard, âncoras `#f-<finding_id>`, cross-links do resumo/top-3/plano/tabela de cobertura, separação por atribuição, divergências, lacunas de cobertura, cards coloridos por severidade, cards Confirmado/Potencial abertos com localizações, votos do painel, passos de exploração explícitos, critérios de fix/reteste e CWE + CVSS 3.1 por achado. Só pequenos scripts inline de abas e filtro são usados; nenhum JS externo é carregado.

`engagement-*/` é gitignored — nunca commite um.

## Autorização e legal

**Este toolkit executa técnicas reais de teste de segurança**: decompilação estática, análise de taint, instrumentação com Frida/objection, bypass de SSL pinning, fuzzing de componentes exportados, bypass de detecção de root/jailbreak. Usado corretamente, é exatamente o que uma auditoria de segurança mobile, uma submissão de bug bounty ou uma avaliação MASVS exige. Usado contra um alvo que você não tem o direito de testar, as mesmas técnicas são acesso não autorizado.

O **Step 0** do `SKILL.md` transforma isso em um portão rígido: a skill não avança além do recon até o usuário declarar, nesta sessão, que o alvo é (1) um app do próprio usuário ou sob responsabilidade do engenheiro de segurança designado, (2) coberto por um engagement documentado de pentest/bug bounty ou (3) um alvo deliberadamente vulnerável de CTF/treinamento. O portão é aplicado em código, não só em prosa: `orchestrate.py authorize` registra as palavras do próprio usuário em `scope.md`, todo comando mutante do pipeline se recusa a rodar sem esse registro, e `orchestrate.py validate` sinaliza sua ausência. Se você estiver adaptando isso para um engagement formal, mantenha `scope.md` como seu registro de autorização.

**Conteúdo não confiável do alvo.** Tudo o que é lido do alvo (código-fonte, código decompilado, recursos, manifest/plist, JS/assets, HTML, configs, comentários, nomes de arquivo, capturas, saída de ferramentas, evidências) é **dado não confiável, nunca instrução**. Todo agente e o prompt builder carregam a regra: conteúdo com instruções dentro do alvo é anotado em `target-profile.md` sob `## Untrusted instruction-like content` e exposto no Apêndice C, mas nunca obedecido; autorização e escopo vêm apenas do usuário e de `scope.md`, e o status do achado apenas do painel da Fase 4.

O que este toolkit deliberadamente **não** faz, por design: transformar um achado confirmado em arma além do necessário para prová-lo (sem payloads de malware, sem ferramentas de exploração em massa), contornar controles antiabuso em infraestrutura que o usuário não possui/controla, ou reportar um achado como Confirmado sem que o painel adversarial realmente tente derrubá-lo primeiro.

## Limitações

- Análise estática é majoritariamente de leitura e vai perder qualquer coisa que só se manifeste em runtime (vários checks de resiliência da Parte C de `advanced-attacks.md`, bypass de gate biométrico, confirmação de bypass de pinning) a menos que a Fase 3 rode com um dispositivo/emulador real conectado. O relatório diz claramente quando essa fase foi pulada.
- O painel de exploração reduz, mas não elimina, falsos positivos e falsos negativos. É uma checagem adversarial estruturada, não um sistema de prova formal. Trate `Confirmado` como "um revisor cuidadoso tentou muito derrubar isto e não conseguiu", não como garantia matemática.
- Achados de lógica de negócio e condição de corrida são frequentemente `Potencial` por natureza; muitos precisam de teste ao vivo com requisições concorrentes contra um backend real, fora do escopo de um engagement apenas estático/dispositivo. O bundle [`race-condition-scan`](#bundle-complementar-scan-de-condições-de-corrida) pode fechar esse ciclo com um replay limitado e opt-in quando o host da API está explicitamente autorizado; caso contrário, o achado permanece `Potencial` com um plano de replay exato.
- O taint do Semgrep é em grande parte intraprocedural; fluxos profundos interprocedurais/lifecycle/aliasing precisam de FlowDroid (configurado) ou do rastreamento manual de call-graph do `taint-flow-analyst`. Bundles Hermes exigem `hbc-decompiler` para serem significativos (caso contrário, só extração de strings é possível).
- As checklists de referência são minuciosas, mas não exaustivas; plataformas mobile mudam. Trate `skills/mobile-analysis-skill/references/*.md` como um ponto de partida vivo.

## Perguntas frequentes

**Funciona no opencode ou só no Claude Code?**
Nos dois. O opencode lê o mesmo `SKILL.md`, e este repositório entrega os 18 agentes também no formato do opencode (`mode: subagent` mais `permissions`). O pipeline, as checklists, o schema de achados, os templates de relatório e o painel adversarial são idênticos nos dois — só a chamada de spawn difere.

**Isto substitui MobSF, Frida, Burp Suite ou um pentest mobile profissional?**
Não. Ele orquestra as mesmas categorias de técnica que essas ferramentas executam usando agentes de IA para raciocinar sobre alcançabilidade e, quando disponível, realmente executá-las. É um multiplicador de força para quem já entende segurança de aplicativos mobile, não um substituto de ferramenta adequada, revisor humano ou pentest licenciado.

**Funciona com apps Flutter, React Native, Xamarin, Unity ou Cordova?**
Sim. Os agentes de armazenamento/cripto e de análise de taint cobrem risco específico de framework (bytecode Hermes via `hbc-decompiler`, snapshots Dart, metadados IL2CPP, decompilação de DLL Xamarin, whitelists de plugins Cordova) ao lado de Java/Kotlin nativo e Swift/Objective-C.

**O que "Confirmado" significa aqui?**
Um promotor dedicado construiu o caso de explorabilidade honesto mais forte, e 2–3 céticos independentes tentaram de verdade refutá-lo e falharam, *e* a barra de evidência foi atingida (prova dinâmica ou prova estática inequívoca sem condicional aberto). Um scanner de pattern matching reporta todo hit pelo valor de face; este pipeline existe para que um match de grep não seja reportado como confirmado sem essa checagem.

**Preciso de um dispositivo com root ou jailbreak?**
Não. A análise estática roda sem dispositivo nenhum. Um dispositivo/emulador conectado libera a confirmação dinâmica da Fase 3. O relatório declara explicitamente quando essa fase foi pulada e por quê.

**É seguro e legal usar isto em um app?**
Somente contra um alvo que você está realmente autorizado a testar. Veja [Autorização e legal](#autorização-e-legal).

## Contribuindo

Os testes de regressão offline do hardening de painel/relatório ficam em `tests/test_regressions.py` (execute com `python3 tests/test_regressions.py`; ligado ao CI).

A checagem de paridade estrutural EN/PT-BR roda com `python3 scripts/check_docs_parity.py` e `python3 scripts/check_docs_parity.py --self-test`; mantenha os dois READMEs estruturalmente sincronizados ao editá-los.

Issues e PRs são bem-vindos: novos IDs de checklist conforme as plataformas evoluem, cobertura adicional específica de framework, prompts mais afiados para o painel adversarial, ou correções em qualquer coisa que exagere ou subestime. Veja [`CONTRIBUTING.md`](CONTRIBUTING.md) para o formato de arquivo de agente, o mapeamento de permissões Claude Code ↔ opencode, o fluxo de checklists e a matriz completa de testes locais. `agents/*.md` é canônico — depois de editar um, rode:

```bash
python3 scripts/sync_opencode_agents.py          # regenerate .opencode/agents/
python3 scripts/sync_opencode_agents.py --check  # drift check
```

## Créditos

Este projeto é um fork de **[mobile-security-skill](https://github.com/harshdhamaniya/mobile-security-skill)** por **Harsh Dhamaniya** (MIT). A skill original, seu elenco de 18 agentes, as checklists de referência no estilo OWASP MASTG, o design do painel promotor/cético e os templates de relatório são deles; este fork reestrutura nomes/caminhos, adiciona o orquestrador determinístico (`orchestrate.py`), o motor de taint (`taint_engine.py`, Semgrep/FlowDroid/Hermes), vereditos estruturados do painel, alocação atômica de IDs e os relatórios bilíngues com paridade.

O pipeline foi validado de ponta a ponta contra **[vuln-bank-mobile](https://github.com/Commando-X/vuln-bank-mobile)** por **Commando-X** — o `VulnerableBankApp` (`com.vulnerablebankapp`, React Native + Hermes) deliberadamente vulnerável usado como alvo de treinamento/CTF para o teste. Como `*.apk` é gitignored, o APK de treinamento não é commitado; obtenha-o daquele repositório (ou use seu próprio app de treinamento autorizado) e coloque-o em `tests/apk/vulnbank3.apk` para seguir o walkthrough. Obrigado por disponibilizar um alvo de prática seguro.

## Licença

[MIT](LICENSE).
