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

#include <Arduino.h>
#include <IPAddress.h>
#include <SPIFFSIniFile.h>

#include <cstddef>

#include "HardwareSerial.h"
#include "tick_default_config.h"
#include "tick_utils.h"
#ifdef USE_OSDP
#include "tick_osdp.h"
#endif

char log_name[CONFIG_VAR_LENGTH];

enum tick_mode current_tick_mode = tick_mode_disabled;

int pin_aux = PIN_AUX_DEFAULT;
int pin_vsense, pin_reset;
float vsense_factor;

int wiegand_pin_d0 = PIN_D0_DEFAULT;
int wiegand_pin_d1 = PIN_D1_DEFAULT;
int wiegand_pulse_width, wiegand_pulse_gap;

int clockanddata_pin_clock, clockanddata_pin_data;
int clockanddata_pulse_width;

int osdp_pin_term = PIN_TERM_DEFAULT;
int osdp_pin_de, osdp_pin_re, osdp_pin_rx, osdp_pin_tx;
int osdp_baudrate, osdp_address;
char osdp_security[CONFIG_VAR_LENGTH];
enum osdp_security_mode osdp_security_mode = osdp_sec_plaintext;
// PD identity defaults (previous hardcoded pd_info values); overridable
// in config so Tick-as-PD can impersonate a specific reader model.
int osdp_vendor_code = 31337;
int osdp_model = 153;
int osdp_serial_number = 0x01020304;
int osdp_firmware_version = 0x0A0B0C0D;
bool osdp_terminator;
bool osdp_audit_secrets = false;
HardwareSerial* osdp_serial = &Serial1;
char osdp_scbk[CONFIG_PASSWORD_LENGTH], osdp_mk[CONFIG_PASSWORD_LENGTH];

char ble_uuid_wiegand_service[CONFIG_UUID_LENGTH],
    ble_uuid_wiegand_characteristic[CONFIG_UUID_LENGTH];
uint32_t ble_passkey;

bool ap_enable, ap_hidden;
char ap_ssid[CONFIG_SSID_LENGTH], ap_psk[CONFIG_PASSWORD_LENGTH];
IPAddress ap_ip;
char station_ssid[CONFIG_SSID_LENGTH], station_psk[CONFIG_PASSWORD_LENGTH];

char mDNShost[CONFIG_VAR_LENGTH];

char DoS_id[CONFIG_PASSWORD_LENGTH];

char ota_password[CONFIG_PASSWORD_LENGTH];

char www_username[CONFIG_VAR_LENGTH], www_password[CONFIG_PASSWORD_LENGTH];

IPAddress syslog_server;
unsigned int syslog_port;
char syslog_service_name[CONFIG_VAR_LENGTH];
char syslog_host[CONFIG_VAR_LENGTH];
byte syslog_priority;

bool loadConfig(const char* filename) {
  const size_t bufferLen = 80;
  char buffer[bufferLen];
#ifdef USE_OSDP
  osdp_audit_secrets = false;
#endif

  output_debug_string(String("Reading config ") + filename + " START");

  SPIFFSIniFile ini(filename);
  if (!ini.open()) {
#ifdef USE_OSDP
    if (strcmp(filename, CONFIG_FILE) == 0 && !osdp_clear_secret_audit())
      output_debug_string("OSDP audit: failed to remove disabled audit file");
#endif
    output_debug_string("Config file not present");
    return false;
  }

  if (!ini.validate(buffer, bufferLen)) {
    ini.close();
#ifdef USE_OSDP
    if (strcmp(filename, CONFIG_FILE) == 0 && !osdp_clear_secret_audit())
      output_debug_string("OSDP audit: failed to remove disabled audit file");
#endif
    output_debug_string("Config file invalid");
    return false;
  }

  char t_tick_mode[CONFIG_VAR_LENGTH];
  ini.getValue("tick", "mode", buffer, bufferLen, t_tick_mode,
               CONFIG_VAR_LENGTH);

  ini.getValue("tick", "name", buffer, bufferLen, log_name, CONFIG_VAR_LENGTH);
  strcpy(mDNShost, log_name);
  ini.getValue("tick", "dos_id", buffer, bufferLen, DoS_id,
               CONFIG_PASSWORD_LENGTH);

  ini.getValue("tick", "pin_vsense", buffer, bufferLen, pin_vsense);
  ini.getValue("tick", "vsense_factor", buffer, bufferLen, vsense_factor);
  ini.getValue("tick", "pin_reset", buffer, bufferLen, pin_reset);
  ini.getValue("tick", "pin_aux", buffer, bufferLen, pin_aux);

  ini.getValue("wiegand", "pin_d0", buffer, bufferLen, wiegand_pin_d0);
  ini.getValue("wiegand", "pin_d1", buffer, bufferLen, wiegand_pin_d1);
#ifdef USE_WIEGAND
  if (strcasecmp(t_tick_mode, "WIEGAND") == 0) {
    current_tick_mode = tick_mode_wiegand;
  }

  ini.getValue("wiegand", "pulse_width", buffer, bufferLen,
               wiegand_pulse_width);
  ini.getValue("wiegand", "pulse_gap", buffer, bufferLen, wiegand_pulse_gap);
#endif

#ifdef USE_CLOCKANDDATA
  if (strcasecmp(t_tick_mode, "CLOCKANDDATA") == 0) {
    current_tick_mode = tick_mode_clockanddata;
  }
  ini.getValue("clockanddata", "pin_clock", buffer, bufferLen,
               clockanddata_pin_clock);
  ini.getValue("clockanddata", "pin_data", buffer, bufferLen,
               clockanddata_pin_data);
  ini.getValue("clockanddata", "pulse_width", buffer, bufferLen,
               clockanddata_pulse_width);
#endif

ini.getValue("osdp", "pin_term", buffer, bufferLen, osdp_pin_term);
ini.getValue("osdp", "pin_de", buffer, bufferLen, osdp_pin_de);
ini.getValue("osdp", "pin_re", buffer, bufferLen, osdp_pin_re);
ini.getValue("osdp", "pin_rx", buffer, bufferLen, osdp_pin_rx);
ini.getValue("osdp", "pin_tx", buffer, bufferLen, osdp_pin_tx);

#ifdef USE_OSDP
  ini.getValue("osdp", "audit_secrets", buffer, bufferLen, osdp_audit_secrets);
  if (strcmp(filename, CONFIG_FILE) == 0 && !osdp_audit_secrets &&
      !osdp_clear_secret_audit())
    output_debug_string("OSDP audit: failed to remove disabled audit file");
  if (strcasecmp(t_tick_mode, "OSDP_PD") == 0) {
    current_tick_mode = tick_mode_osdp_pd;
  }
  if (strcasecmp(t_tick_mode, "OSDP_CP") == 0) {
    current_tick_mode = tick_mode_osdp_cp;
  }

  ini.getValue("osdp", "baudrate", buffer, bufferLen, osdp_baudrate);

  if (osdp_baudrate != 9600 && osdp_baudrate != 19200 &&
      osdp_baudrate != 38400 && osdp_baudrate != 115200 &&
      osdp_baudrate != 230400) {
    output_debug_string("Invalid OSDP baudrate");
    osdp_baudrate = 115200;
  }

  ini.getValue("osdp", "terminator", buffer, bufferLen, osdp_terminator);
  ini.getValue("osdp", "address", buffer, bufferLen, osdp_address);

  ini.getValue("osdp", "scbk", buffer, bufferLen, osdp_scbk,
               CONFIG_PASSWORD_LENGTH);
  ini.getValue("osdp", "mk", buffer, bufferLen, osdp_mk,
               CONFIG_PASSWORD_LENGTH);

  ini.getValue("osdp", "security", buffer, bufferLen, osdp_security,
               CONFIG_VAR_LENGTH);
  ini.getValue("osdp", "vendor_code", buffer, bufferLen, osdp_vendor_code);
  ini.getValue("osdp", "model", buffer, bufferLen, osdp_model);
  ini.getValue("osdp", "serial_number", buffer, bufferLen,
               osdp_serial_number);
  ini.getValue("osdp", "firmware_version", buffer, bufferLen,
               osdp_firmware_version);

  if (strcasecmp(osdp_security, "install") == 0) {
    osdp_security_mode = osdp_sec_install;
  } else if (strcasecmp(osdp_security, "enforce") == 0) {
    osdp_security_mode = osdp_sec_enforce;
  } else if (strcasecmp(osdp_security, "scbk") == 0) {
    osdp_security_mode = osdp_sec_scbk;
  } else if (strcasecmp(osdp_security, "plaintext") == 0) {
    osdp_security_mode = osdp_sec_plaintext;
  } else {
    // Derived: with a key we mean to use it; without one a PD would be in
    // install mode under LibOSDP (resolved for real in osdp_init()).
    osdp_security_mode = (strlen(osdp_scbk) == 32) ? osdp_sec_scbk
                                                   : osdp_sec_plaintext;
  }



#endif

#ifdef USE_WIFI
  ini.getValue("wifi_hotspot", "enable", buffer, bufferLen, ap_enable);
  ini.getValue("wifi_hotspot", "hidden", buffer, bufferLen, ap_hidden);
  ini.getValue("wifi_hotspot", "ssid", buffer, bufferLen, ap_ssid,
               CONFIG_SSID_LENGTH);
  ini.getValue("wifi_hotspot", "psk", buffer, bufferLen, ap_psk,
               CONFIG_PASSWORD_LENGTH);
  ini.getIPAddress("wifi_hotspot", "ip", buffer, bufferLen, ap_ip);
  ini.getValue("wifi_client", "ssid", buffer, bufferLen, station_ssid,
               CONFIG_SSID_LENGTH);
  ini.getValue("wifi_client", "psk", buffer, bufferLen, station_psk,
               CONFIG_PASSWORD_LENGTH);
#endif

#ifdef USE_MDNS_RESPONDER
  ini.getValue("mdns", "host", buffer, bufferLen, mDNShost, CONFIG_VAR_LENGTH);
#endif

#ifdef USE_SYSLOG
  ini.getIPAddress("syslog", "server", buffer, bufferLen, syslog_server);
  ini.getValue("syslog", "port", buffer, bufferLen, syslog_port);
  ini.getValue("syslog", "priority", buffer, bufferLen, syslog_priority);
  ini.getValue("syslog", "service", buffer, bufferLen, syslog_service_name,
               CONFIG_VAR_LENGTH);
  ini.getValue("syslog", "host", buffer, bufferLen, syslog_host,
               CONFIG_VAR_LENGTH);
#endif

#ifdef USE_OTA
  ini.getValue("ota", "password", buffer, bufferLen, ota_password,
               CONFIG_PASSWORD_LENGTH);
#endif

#ifdef USE_HTTP
  ini.getValue("http", "username", buffer, bufferLen, www_username,
               CONFIG_VAR_LENGTH);
  ini.getValue("http", "password", buffer, bufferLen, www_password,
               CONFIG_PASSWORD_LENGTH);
#endif

#ifdef USE_BLE
  ini.getValue("ble", "service", buffer, bufferLen, ble_uuid_wiegand_service,
               CONFIG_UUID_LENGTH);
  ini.getValue("ble", "characteristic", buffer, bufferLen,
               ble_uuid_wiegand_characteristic, CONFIG_UUID_LENGTH);
  ini.getValue("ble", "passkey", buffer, bufferLen, ble_passkey);
#endif

  ini.close();

  output_debug_string("Reading config END");
  return true;
}
