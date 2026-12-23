package com.example;
class MainActivity {
  void onCreate(Intent intent, WebView webView) {
    String url = intent.getStringExtra("url");
    webView.loadUrl(url);
    String api = "https://api.example.com/v1/users/42";
    String sdk = "https://app.firebaseio.com/";
  }
}
