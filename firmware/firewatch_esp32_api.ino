#include <WiFi.h>
#include <HTTPClient.h>
#include <WiFiClientSecure.h>

const char* DASHBOARD_URL =
    "https://firewatchproj.vercel.app/api/report";

WiFiClientSecure reportClient;

void configureReportTls() {
  // Development-only certificate verification bypass.
  // Replace with setCACert(<Vercel root/intermediate CA PEM>) for production.
  reportClient.setInsecure();
}

bool sendFireWatchReport(const char* bracket,
                         const char* location,
                         const char* tag,
                         float weight,
                         float tilt,
                         bool removed,
                         const char* status,
                         int daysSinceInspection,
                         uint32_t reportedTime) {
  if (WiFi.status() != WL_CONNECTED) return false;

  String json = "{";
  json += "\"bracket\":\"" + String(bracket) + "\",";
  json += "\"location\":\"" + String(location) + "\",";
  json += "\"tag\":\"" + String(tag) + "\",";
  json += "\"weight\":" + String(weight, 2) + ",";
  json += "\"tilt\":" + String(tilt, 1) + ",";
  json += "\"removed\":" + String(removed ? "true" : "false") + ",";
  json += "\"status\":\"" + String(status) + "\",";
  json += "\"daysSinceInspection\":" + String(daysSinceInspection) + ",";
  json += "\"time\":" + String(reportedTime);
  json += "}";

  HTTPClient http;
  http.setTimeout(8000);
  http.setConnectTimeout(8000);
  if (!http.begin(reportClient, DASHBOARD_URL)) return false;
  http.addHeader("Content-Type", "application/json");

  int code = http.POST(json);
  String response = http.getString();
  http.end();

  Serial.printf("FireWatch report HTTP %d: %s\n", code, response.c_str());
  return code >= 200 && code < 300;
}
