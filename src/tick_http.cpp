// Copyright (C) 2024, 2025 Jakub "lenwe" Kramarz
// This file is part of The Tick.
// 
// The Tick is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
// 
// The Tick is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
// 
// You should have received a copy of the GNU General Public License

#ifdef USE_HTTP

#ifndef USE_WIFI
#error "USE_HTTP must be used with USE_WIFI"
#endif

#include <Arduino.h>
#include <WebServer.h>
#include <FS.h>
#include <SPIFFS.h>
#include "tick_utils.h"
#include "tick_http.h"
#ifdef USE_OSDP
#include "tick_osdp.h"
#endif
#include "tick_https.h"

SecureWebServer server(443);
WebServer redirectServer(80);
File fsUploadFile;

#ifdef USE_OTA_HTTP
#include <Update.h>
#include <StreamString.h>

// The web update endpoint. This mirrors the Arduino HTTPUpdateServer, but the
// CSRF origin check accepts both schemes, because the interface itself is now
// served over HTTPS (the library implementation hardcodes "http://").
static const char serverIndex[] =
    "<!DOCTYPE html>\n"
    "<html lang='en'>\n"
    "<head>\n"
    "  <meta charset='utf-8'>\n"
    "  <meta name='viewport' content='width=device-width,initial-scale=1'/>\n"
    "</head>\n"
    "<body>\n"
    "  <form method='POST' action='' enctype='multipart/form-data'>\n"
    "    Firmware:<br>\n"
    "    <input type='file' accept='.bin,.bin.gz' name='firmware'>\n"
    "    <input type='submit' value='Update Firmware'>\n"
    "  </form>\n"
    "  <form method='POST' action='' enctype='multipart/form-data'>\n"
    "    FileSystem:<br>\n"
    "    <input type='file' accept='.bin,.bin.gz,.image' name='filesystem'>\n"
    "    <input type='submit' value='Update FileSystem'>\n"
    "  </form>\n"
    "</body>\n"
    "</html>";
static const char successResponse[] = "<META http-equiv=\"refresh\" content=\"15;URL=/\">Update Success! Rebooting...";
static const char *csrfHeaders[2] = {"Origin", "Host"};

static bool updateAccepted = false;
static String updateError;

static void setUpdaterError(void) {
  Update.printError(DBG_OUTPUT_PORT);
  StreamString str;
  Update.printError(str);
  updateError = str.c_str();
}

static void handleUpdatePage(void) {
  server.send_P(200, "text/html", serverIndex);
}

static void handleUpdateUpload(void) {
  HTTPUpload &upload = server.upload();
  if (upload.status == UPLOAD_FILE_START) {
    updateError = "";
    updateAccepted = true;

    const String origin = server.header("Origin");
    const String host = server.header("Host");
    if (origin != String("https://") + host && origin != String("http://") + host) {
      DBG_OUTPUT_PORT.println("Update: wrong origin received: " + origin);
      updateError = F("Wrong origin received!");
      updateAccepted = false;
      return;
    }

    DBG_OUTPUT_PORT.println("Update: " + upload.filename);
    if (upload.name == "filesystem") {
      if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASHFS)) {
        setUpdaterError();
      }
    } else {
      const uint32_t maxSketchSpace = ESP.getFreeSketchSpace() & 0xFFFFF000;
      if (!Update.begin(maxSketchSpace, U_FLASH)) {
        setUpdaterError();
      }
    }
  } else if (updateAccepted && upload.status == UPLOAD_FILE_WRITE && updateError.length() == 0) {
    if (Update.write(upload.buf, upload.currentSize) != upload.currentSize) {
      setUpdaterError();
    }
  } else if (updateAccepted && upload.status == UPLOAD_FILE_END && updateError.length() == 0) {
    if (!Update.end(true)) {
      setUpdaterError();
    }
  } else if (updateAccepted && upload.status == UPLOAD_FILE_ABORTED) {
    Update.end();
  }
  delay(0);
}

static void handleUpdatePost(void) {
  if (!updateAccepted) {
    server.send(200, "text/html", String(F("Update error: ")) + updateError);
    return;
  }
  if (Update.hasError()) {
    server.send(200, "text/html", String(F("Update error: ")) + updateError);
  } else {
    server.send(200, "text/html", successResponse);
    delay(100);
    server.client().stop();
    ESP.restart();
  }
}
#endif

void handleTxId() {
  if (!server.hasArg("v")) {
    server.send(500, F("text/plain"), F("BAD ARGS"));
    return;
  }
  String value = server.arg("v");
  // DBG_OUTPUT_PORT.println("handleTxId: " + value);
  String sendValue = value.substring(0, value.indexOf(":"));
  sendValue.toUpperCase();
  unsigned long bitcount = value.substring(value.indexOf(":") + 1).toInt();
  transmit_id(sendValue, bitcount);

  server.send(200, F("text/plain"), "");
}

bool basicAuthFailed() {
  if (strlen(www_username) > 0 && strlen(www_password) > 0) {
    if (!server.authenticate(www_username, www_password)){
      server.requestAuthentication();
      return true;
    }
  }
  return false; // This is good
}


String getContentType(String filename) {
  if (server.hasArg("download"))
    return F("application/octet-stream");
  else if (filename.endsWith(".htm") || filename.endsWith(".html"))
    return F("text/html");
  else if (filename.endsWith(".css"))
    return F("text/css");
  else if (filename.endsWith(".js"))
    return F("application/javascript");
  return "text/plain";
}

bool handleFileRead(String path) {
  DBG_OUTPUT_PORT.println("handleFileRead: " + path);
  if (path.equals(F("/"))) {
    switch (current_tick_mode) {
#ifdef USE_WIEGAND
      case tick_mode_wiegand:
        path = F("/wiegand.html");
        break;
#endif
#ifdef USE_CLOCKANDDATA
      case tick_mode_clockanddata:
        path = F("/clockanddata.html");
        break;
#endif
#ifdef USE_OSDP
      case tick_mode_osdp_cp:
      case tick_mode_osdp_pd:
        path = F("/osdp.html");
        break;
#endif
      default:
        path = F("/dashboard.html");
    }
  }
  if (path.endsWith(F("/"))) path += F("index.html");
  String contentType = getContentType(path);
  String pathWithGz = path + F(".gz");
  if (SPIFFS.exists(pathWithGz) || SPIFFS.exists(path)) {
    if (SPIFFS.exists(pathWithGz)) path += F(".gz");
    File file = SPIFFS.open(path, "r");
    server.sendHeader("Now", String(millis()));
    server.streamFile(file, contentType);
    file.close();
    return true;
  }
  return false;
}

void handleFileUpload() {
  if (basicAuthFailed()) return;
  if (server.uri() != F("/edit")) return;
  HTTPUpload &upload = server.upload();
  if (upload.status == UPLOAD_FILE_START) {
    String filename = upload.filename;
    if (!filename.startsWith("/")) filename = "/" + filename;
    DBG_OUTPUT_PORT.println("handleFileUpload Name: " + filename);
    fsUploadFile = SPIFFS.open(filename, "w");
    filename = String();
  } else if (upload.status == UPLOAD_FILE_WRITE) {
    if (fsUploadFile) fsUploadFile.write(upload.buf, upload.currentSize);
  } else if (upload.status == UPLOAD_FILE_END) {
    if (fsUploadFile) fsUploadFile.close();
    DBG_OUTPUT_PORT.println("handleFileUpload Size: " + upload.totalSize);
  }
}

void handleFileList() {
  if (basicAuthFailed()) return;
  if (!server.hasArg("dir")) {
    server.send(500, "text/plain", "BAD ARGS");
    return;
  }

  String path = server.arg("dir");
  DBG_OUTPUT_PORT.println("handleFileList: " + path);

  File dir = SPIFFS.open(path);

  String output = "[";
  while (File file = dir.openNextFile()) {
    if (strstr(file.path(), ".gz") != NULL) {
      continue;
    }
    if (strstr(file.path(), ".html") != NULL) {
      continue;
    }
    if (strstr(file.path(), "/static") != NULL) {
      continue;
    }
    if (strcmp(file.path(), TLS_KEY_FILE) == 0) {
      continue;  // the TLS private key is never listed
    }

    if (output != "[") {
      output += ",";
    }
    output += "{\"type\":\"";
    if (file.isDirectory()) {
      output += "dir";
    } else {
      output += "file";
    }
    output += "\",\"name\":\"";
    output += String(file.path()).substring(1);
    output += "\"}";
  }

  output += "]";

  dir.close();
  server.send(200, "text/json", output);
}

void handleDoS() {
  if (basicAuthFailed())
    return;
  jamming_enable();
  server.send(200, F("text/plain"), "");
  output_debug_string(F("DoS MODE"));
  append_log("dos", "enabled by API request");
}

void handleDisableDoS() {
  if (basicAuthFailed())
    return;
  jamming_disable();
  server.send(200, F("text/plain"), "");
  output_debug_string(F("DoS MODE deactivated"));
  append_log("dos", "disabled by API request");
}

void handleRestart() {
  if (basicAuthFailed())
    return;
  output_debug_string(F("RESET"));
  append_log("boot", "reset by API request");
  server.send(200, "text/plain", "OK");
  ESP.restart();
}

void handleKeyDenied() {
  server.send(403, F("text/plain"), F("Forbidden"));
}

void clearConfig(){
  if (basicAuthFailed())
    return;
  clear_config();
  server.send(200, "text/plain", "OK");
  ESP.restart();
}

#ifdef USE_OSDP
static int osdpArgInt(const char *name, int dflt = 0) {
  return server.hasArg(name) ? server.arg(name).toInt() : dflt;
}

static int hexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static void handleOsdpStatus() {
  if (basicAuthFailed()) return;
  server.send(200, "text/json", osdp_report_json());
}

static void handleOsdpRun() {
  if (basicAuthFailed()) return;
  bool ok = osdp_start_assessment();
  server.send(ok ? 200 : 400, "text/json",
              String("{\"started\":") + (ok ? "true" : "false") + "}");
}

static void handleOsdpReset() {
  if (basicAuthFailed()) return;
  osdp_reset_stats();
  server.send(200, "text/plain", "OK");
}

static void handleOsdpCapture() {
  server.sendHeader("Cache-Control", "no-store");
  if (basicAuthFailed()) return;
  // Verbatim capture export: dumps may contain credentials or key material
  // that was on the wire (research-tool policy) -- treat downloads as sensitive.
  if (server.hasArg("format") && server.arg("format") == "pcap") {
    server.sendHeader("Content-Disposition",
                      "attachment; filename=\"osdp-capture.pcap\"");
    server.send(200, "application/octet-stream", osdp_capture_pcap());
    return;
  }
  server.send(200, "text/plain", osdp_capture_dump());
}

static void handleOsdpCaptureControl() {
  if (basicAuthFailed()) return;
  if (server.hasArg("clear") && server.arg("clear") == "1") {
    osdp_capture_clear();
  } else if (server.hasArg("stop") && server.arg("stop") == "1") {
    osdp_capture_stop();
  } else if (server.hasArg("start") && server.arg("start") == "1") {
    size_t kb = server.hasArg("kb") ? (size_t)server.arg("kb").toInt() : 32;
    bool ok = osdp_capture_start(kb * 1024);
    server.send(200, "text/json",
                String("{\"started\":") + (ok ? "true" : "false") +
                    ",\"recording\":" + (osdp_capture_recording() ? "true" : "false") +
                    "}");
    return;
  }
  server.send(200, "text/json",
              String("{\"recording\":") + (osdp_capture_recording() ? "true" : "false") +
                  ",\"has_data\":" + (osdp_capture_has_data() ? "true" : "false") +
                  ",\"frames\":" + String(osdp_capture_frames()) +
                  ",\"dropped\":" + String(osdp_capture_dropped()) +
                  ",\"bytes\":" + String(osdp_capture_bytes()) + "}");
}

static void handleOsdpAuditDownload() {
  server.sendHeader("Cache-Control", "no-store");
  if (basicAuthFailed()) return;
  const char *path = osdp_secret_audit_path();
  File file = SPIFFS.open(path, "r");
  if (!file) {
    server.send(404, "text/plain", "OSDP secret audit file not found");
    return;
  }
  server.sendHeader("Content-Disposition",
                    "attachment; filename=\"osdp-secret-audit.jsonl\"");
  server.streamFile(file, "application/json");
  file.close();
}

static void handleOsdpAuditClear() {
  server.sendHeader("Cache-Control", "no-store");
  if (basicAuthFailed()) return;
  bool existed = SPIFFS.exists(osdp_secret_audit_path());
  if (!osdp_clear_secret_audit()) {
    server.send(500, "text/plain", "Unable to clear OSDP secret audit file");
    return;
  }
  server.send(200, "text/plain",
              existed ? "OSDP secret audit cleared" : "OSDP secret audit was already absent");
}

static void handleOsdpCmd() {
  if (basicAuthFailed()) return;
  String t = server.hasArg("t") ? server.arg("t") : "";
  int result = -100;  // -100 = not applicable in current mode

  if (current_tick_mode == tick_mode_osdp_cp) {
    if (t == "led") {
      result = osdp_cp_cmd_led(osdpArgInt("reader"), osdpArgInt("led"),
                               osdpArgInt("on", 2), osdpArgInt("off", 0),
                               osdpArgInt("timer", 10));
    } else if (t == "buzzer") {
      result = osdp_cp_cmd_buzzer(osdpArgInt("reader"), osdpArgInt("ctrl", 2),
                                  osdpArgInt("on", 1), osdpArgInt("off", 0),
                                  osdpArgInt("rep", 1));
    } else if (t == "text") {
      result = osdp_cp_cmd_text(osdpArgInt("reader"), osdpArgInt("ctrl", 3),
                                osdpArgInt("temp", 5), osdpArgInt("row", 1),
                                osdpArgInt("col", 1),
                                server.hasArg("text") ? server.arg("text") : "");
    } else if (t == "output") {
      result = osdp_cp_cmd_output(osdpArgInt("no"), osdpArgInt("ctrl"),
                                  osdpArgInt("timer"));
    } else if (t == "status") {
      result = osdp_cp_cmd_status(osdpArgInt("type"));
    } else if (t == "mfg") {
      String hex = server.hasArg("data") ? server.arg("data") : "";
      uint8_t buf[OSDP_CMD_MFG_MAX_DATALEN];
      uint8_t n = 0;
      bool hex_ok = (hex.length() % 2 == 0) && hex.length() / 2 <= (int)sizeof(buf);
      if (hex_ok) {
        for (size_t i = 0; i + 1 < hex.length(); i += 2) {
          int a = hexNibble(hex[i]), b = hexNibble(hex[i + 1]);
          if (a < 0 || b < 0) { hex_ok = false; break; }
          buf[n++] = (uint8_t)((a << 4) | b);
        }
      }
      if (!hex_ok) {
        server.send(400, "text/plain", "bad data hex");
        return;
      }
      result = osdp_cp_cmd_mfg((uint32_t)osdpArgInt("vendor"),
                               (uint8_t)osdpArgInt("cmd"), buf, n);
    } else if (t == "comset") {
      if (!server.hasArg("confirm") || server.arg("confirm") != "1") {
        server.send(403, "text/plain", "destructive: confirm=1 required");
        return;
      }
      result = osdp_cp_cmd_comset((uint8_t)osdpArgInt("addr", osdp_address),
                                  (uint32_t)osdpArgInt("baud", osdp_baudrate));
    } else if (t == "keyset") {
      if (!server.hasArg("confirm") || server.arg("confirm") != "1") {
        server.send(403, "text/plain", "destructive: confirm=1 required");
        return;
      }
      String key = server.hasArg("key") ? server.arg("key") : "";
      if (key.length() != 32) {
        server.send(400, "text/plain", "key must be 32 hex chars");
        return;
      }
      uint8_t kb[16];
      bool ok = true;
      for (int i = 0; i < 16; i++) {
        int a = hexNibble(key[i * 2]), b = hexNibble(key[i * 2 + 1]);
        if (a < 0 || b < 0) { ok = false; break; }
        kb[i] = (uint8_t)((a << 4) | b);
      }
      if (!ok) {
        server.send(400, "text/plain", "key must be hex");
        return;
      }
      result = osdp_cp_cmd_keyset((uint8_t)osdpArgInt("keytype", 1), kb);
      memset(kb, 0, sizeof(kb));
    }
  } else if (current_tick_mode == tick_mode_osdp_pd) {
    if (t == "keypress") {
      String digits = server.hasArg("digits") ? server.arg("digits") : "";
      osdp_transmit_keypress(digits);
      result = 0;
    }
  }

  if (result == -100) {
    server.send(400, "text/plain", "unknown cmd or not CP/PD mode");
    return;
  }
  String json = "{\"result\":" + String(result) + "}";
  server.send(200, "text/json", json);
}

static void handleOsdpResults() {
  if (basicAuthFailed()) return;
  // Historical results may contain secrets; only generate fresh reports.
  server.send(200, "text/json", osdp_report_json());
}

static void handleOsdpScan() {
  if (basicAuthFailed()) return;
  if (server.hasArg("stop") && server.arg("stop") == "1") {
    bool stopped = osdp_scan_stop();
    server.send(200, "text/json",
                String("{\"stopped\":") + (stopped ? "true" : "false") + "}");
    return;
  }
  static const uint32_t allowed_bauds[] = {9600, 19200, 38400, 57600, 115200};
  uint32_t bauds[5];
  uint8_t baud_count = 0;
  String bauds_arg =
      server.hasArg("bauds") ? server.arg("bauds")
                             : String("9600,19200,38400,57600,115200");
  int pos = 0;
  while (pos < (int)bauds_arg.length()) {
    int comma = bauds_arg.indexOf(',', pos);
    String token = comma < 0 ? bauds_arg.substring(pos)
                             : bauds_arg.substring(pos, comma);
    token.trim();
    if (token.length()) {
      long b = token.toInt();
      bool known = false;
      for (uint32_t d : allowed_bauds)
        if ((uint32_t)b == d) known = true;
      if (!known || baud_count >= 5) {
        server.send(400, "text/plain",
                    "bad bauds (allowed: 9600,19200,38400,57600,115200; max 5)");
        return;
      }
      bauds[baud_count++] = (uint32_t)b;
    }
    if (comma < 0) break;
    pos = comma + 1;
  }
  if (baud_count == 0) {
    server.send(400, "text/plain", "no baud rates given");
    return;
  }
  int addr_min = server.hasArg("addr_min") ? server.arg("addr_min").toInt() : 1;
  int addr_max = server.hasArg("addr_max") ? server.arg("addr_max").toInt() : 126;
  if (addr_min < 1 || addr_max > 126 || addr_min > addr_max) {
    server.send(400, "text/plain", "addr_min/addr_max must satisfy 1 <= min <= max <= 126");
    return;
  }
  bool started =
      osdp_scan_start(bauds, baud_count, (uint8_t)addr_min, (uint8_t)addr_max);
  server.send(200, "text/json",
              String("{\"started\":") + (started ? "true" : "false") +
                  ",\"running\":" + (osdp_scan_running() ? "true" : "false") + "}");
}
#endif


void http_init(void){

  // TLS material: load the stored certificate or generate it on first boot
  if (!server.prepare()) {
    output_debug_string(F("HTTPS setup failed"));
    return;
  }

  // SERVER INIT
  server.on("/dos", HTTP_GET, handleDoS);
  server.on("/disabledos", HTTP_GET, handleDisableDoS);
  server.on("/txid", HTTP_GET, handleTxId);
  server.on("/clear", HTTP_GET, clearConfig);
#ifdef USE_OSDP
  server.on("/osdp/status", HTTP_GET, handleOsdpStatus);
  server.on("/osdp/run", HTTP_GET, handleOsdpRun);
  server.on("/osdp/cmd", HTTP_POST, handleOsdpCmd);
  server.on("/osdp/results", HTTP_GET, handleOsdpResults);
  server.on("/osdp/capture", HTTP_GET, handleOsdpCapture);
  server.on("/osdp/capture", HTTP_POST, handleOsdpCaptureControl);
  server.on("/osdp/resetstats", HTTP_GET, handleOsdpReset);
  server.on("/osdp/audit", HTTP_GET, handleOsdpAuditDownload);
  server.on("/osdp/audit/clear", HTTP_POST, handleOsdpAuditClear);
  server.on("/osdp/scan", HTTP_GET, []() {
    if (basicAuthFailed()) return;
    server.send(200, "text/json", osdp_scan_json());
  });
  server.on("/osdp/scan", HTTP_POST, handleOsdpScan);
#endif

  // list directory
  server.on("/list", HTTP_GET, handleFileList);
  // load editor
  server.on("/edit", HTTP_GET, [](){
    if (basicAuthFailed()) return false;
    if (!handleFileRead("/editor.html")) {
      server.send(404, "text/plain", "FileNotFound");
    }
    return true;
  });

  // first callback is called after the request has ended with all parsed arguments
  // second callback handles file uploads at that location
  server.on(
      "/edit", HTTP_POST, []()
      { server.send(200, "text/plain", ""); },
      handleFileUpload);
  server.on("/restart", HTTP_GET, handleRestart);

  // called when the url is not defined here
  // use it to load content from SPIFFS
  server.onNotFound([](){
    if (basicAuthFailed())
      return false;
    if (!handleFileRead(server.uri()))
      server.send(404, "text/plain", "FileNotFound");
    return true;
  });

  server.on("/version", HTTP_GET, []() {
    if (basicAuthFailed())
      return false;

      if (server.hasArg("epoch")) {
        static bool epoch_registered = false;
        if(!epoch_registered) {
          append_log("epoch", server.arg("epoch"));
          epoch_registered = true;
        }
      }
    
      String path = server.arg("dir");

    String current_mode = "invalid";
    switch(current_tick_mode){
      #ifdef USE_WIEGAND
      case tick_mode_wiegand:
        current_mode = "wiegand";
        break;
      #endif
      #ifdef USE_CLOCKANDDATA
      case tick_mode_clockanddata:
        current_mode = "clockanddata";
        break;
      #endif
      #ifdef USE_OSDP
      case tick_mode_osdp_cp:
        current_mode = "osdp_cp";
        break;
      case tick_mode_osdp_pd:
        current_mode = "osdp_pd";
        break;
      #endif
    }

    String json = "{\"version\":\"" + String(VERSION) + "\",\"log_name\":\"" + String(log_name) + "\",\"ChipID\":\"" + String(getChipID(), HEX) + "\", \"features\": [" + 

    #ifdef USE_WIEGAND
    "\"wiegand\", " +
    #endif

    #ifdef USE_CLOCKANDDATA
    "\"clockanddata\", " +
    #endif

    #ifdef USE_OSDP
    "\"osdp\", " +
    #endif

    #ifdef USE_BLE
    "\"ble\", " +
    #endif

    #ifdef USE_WIFI
    "\"wifi\", " +
    #endif

    #ifdef USE_MDNS_RESPONDER
    "\"mdns\", " +
    #endif

    #ifdef USE_OTA
    "\"ota\", " +
    #endif
  
    #ifdef USE_OTA_HTTP
    "\"ota_http\", " +
    #endif

    #ifdef USE_SYSLOG
    "\"syslog\", " +
    #endif

    #ifdef USE_LCD
    "\"lcd\", " +
    #endif

    "\"https\"], \"mode\": \"" + current_mode + "\"}\n";
    server.send(200, "text/json", json);
    return true;
  });

  // //get heap status, analog input value and all GPIO statuses in one json call
  server.on("/all", HTTP_GET, [](){
    if (basicAuthFailed())
      return false;

    uint32_t data = 
      (digitalRead(wiegand_pin_d0) == HIGH ? 1:0)   * 1 +
      (digitalRead(wiegand_pin_d1) == HIGH ? 1:0)   * 2 +
      (digitalRead(pin_aux) == HIGH ? 1:0) * 4 +
      (digitalRead(pin_reset) == HIGH ? 1:0) * 8;
      
      
    String json = "{";
    json += "\"heap\":" + String(ESP.getFreeHeap());
    json += ", \"vdc\":" + String(readVDCVoltage());
    json += ", \"gpio\":"+String((uint32_t) data);
    json += "}";
    server.send(200, "text/json", json);
    return true;
  });

  // Web firmware update endpoint. It must be registered before the catch-all
  // static file server below, whose handler would otherwise shadow it.
#ifdef USE_OTA_HTTP
  server.collectHeaders(csrfHeaders, 2);
  server.on("/update", HTTP_GET, handleUpdatePage);
  server.on("/update", HTTP_POST, handleUpdatePost, handleUpdateUpload);  // This doesn't do authentication
#endif

  // The TLS private key must not be downloadable through the static file
  // server (the certificate itself is public information and stays served).
  server.on(TLS_KEY_FILE, HTTP_ANY, handleKeyDenied);

  server.serveStatic("/static", SPIFFS, "/static", "max-age=86400");
  server.serveStatic("/config.txt", SPIFFS, "/config.txt", "max-age=0");
  server.serveStatic("/log.txt", SPIFFS, "/log.txt", "max-age=0");
  server.serveStatic("/", SPIFFS, "/", "max-age=60");

  // Plain HTTP is not served: answer every request on port 80 with a redirect
  // to the HTTPS interface of the same host. Only the path is preserved, the
  // query string is dropped.
  redirectServer.enableDelay(false);
  redirectServer.onNotFound([]() {
    const String host = redirectServer.hostHeader();
    if (host.length() == 0) {
      redirectServer.send(400, F("text/plain"), F("Bad Request"));
      return;
    }
    String location = String(F("https://"));
    location += host;
    location += redirectServer.uri();
    redirectServer.sendHeader(F("Location"), location);
    redirectServer.send(301, F("text/plain"), F(""));
  });
  redirectServer.begin();

  server.begin();
}
void http_loop(void){
    // Check for HTTP requests
  server.handleClient();
  redirectServer.handleClient();
}

#else

void http_init(void){}
void http_loop(void){}

#endif