#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include "mbedtls/md.h"

const char* ssid = "Dialog 4G 321";
const char* password = "75688159";
const String nodeUrl = "http://192.168.8.150:5000"; 
const String minerAddr = "MLK_3feb417c7499ce07db043a7e83f90989";

String sha256(String payload) {
    byte shaResult[32]; mbedtls_md_context_t ctx; mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
    mbedtls_md_starts(&ctx); mbedtls_md_update(&ctx, (const unsigned char*)payload.c_str(), payload.length());
    mbedtls_md_finish(&ctx, shaResult); mbedtls_md_free(&ctx);
    String hashStr = ""; for(int i=0; i<32; i++) { char str[3]; sprintf(str, "%02x", (int)shaResult[i]); hashStr += str; }
    return hashStr;
}

void setup() {
    Serial.begin(115200); WiFi.begin(ssid, password);
    while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
    Serial.println("\n✅ Microlk Miner Connected!");
}

void loop() {
    if (WiFi.status() == WL_CONNECTED) {
        HTTPClient http; http.begin(nodeUrl + "/pool/job");
        if (http.GET() == 200) {
            StaticJsonDocument<512> doc; deserializeJson(doc, http.getString());
            long index = doc["index"]; String prev = doc["prev_hash"].as<String>(); String target = doc["esp_diff"].as<String>();
            long nonce = 0;
            while(true) {
                String guess = sha256(prev + String(index) + String(nonce));
                if (guess.startsWith(target)) {
                    http.begin(nodeUrl + "/pool/submit"); http.addHeader("Content-Type", "application/json");
                    if(http.POST("{\"miner_address\":\""+minerAddr+"\",\"miner_type\":\"ESP32\",\"nonce\":"+String(nonce)+",\"index\":"+String(index)+",\"previous_hash\":\""+prev+"\"}") == 200) {
                        String res = http.getString();
                        if(res.indexOf("block") > 0) Serial.println("🚀 BOOM! ESP32 Mined a FULL BLOCK!");
                        else Serial.println("✨ Share Accepted! Points earned.");
                    }
                    break;
                }
                nonce++; if (nonce % 500 == 0) yield();
            }
        }
        http.end();
    } delay(500);
}