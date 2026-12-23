package com.example.request;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

class SigningClient {
  byte[] signPrimary(byte[] payload, byte[] seed) throws Exception {
    byte[] derived = MessageDigest.getInstance("SHA-256").digest(seed);
    SecretKeySpec key = new SecretKeySpec(derived, "HmacSHA256");
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(key);
    mac.update(payload);
    return mac.doFinal();
  }

  byte[] signSecondary(byte[] payload, byte[] seed) throws Exception {
    SecretKeySpec key = new SecretKeySpec(seed, "HmacSHA1");
    Mac alternate = Mac.getInstance("HmacSHA1");
    alternate.init(key);
    alternate.update(payload);
    return alternate.doFinal();
  }

  // Mac.getInstance("HmacSHA256") in a comment must not become a candidate.
  byte[] decoyNote() {
    return "javax.crypto.Mac.getInstance is not a call site in this string".getBytes();
  }
}
