#include "../include/tick_osdp_tap.h"
#include <cassert>
#include <vector>

static std::vector<uint8_t> frame(uint8_t addr, uint8_t code,
                                  const std::vector<uint8_t> &data) {
  std::vector<uint8_t> f = {0x53, addr, 0, 0, 4, code};
  f.insert(f.end(), data.begin(), data.end());
  f[2] = static_cast<uint8_t>(f.size() + 2);
  uint16_t crc = osdp_tap::crc16_itu_t(0x1d0f, f.data(), f.size());
  f.push_back(crc & 255);
  f.push_back(crc >> 8);
  return f;
}

int main() {
  osdp_tap::Parser parser;
  auto bad = frame(5, osdp_tap::CODE_KEYSET, std::vector<uint8_t>(18));
  bad.back() ^= 1;
  parser.feed(bad.data(), bad.size(), false, nullptr, nullptr);
  assert(parser.stats().bad_check_rx == 1);
  assert(!parser.stats().peer_plaintext_keyset);
  auto wrong = frame(0x85, osdp_tap::CODE_KEYSET, std::vector<uint8_t>(18));
  parser.feed(wrong.data(), wrong.size(), false, nullptr, nullptr);
  assert(!parser.stats().peer_plaintext_keyset);
  auto short_frame = frame(5, osdp_tap::CODE_KEYSET, {});
  parser.feed(short_frame.data(), short_frame.size(), false, nullptr, nullptr);
  assert(!parser.stats().peer_plaintext_keyset);
  auto good = frame(5, osdp_tap::CODE_KEYSET, std::vector<uint8_t>(18));
  parser.feed(good.data(), good.size(), false, nullptr, nullptr);
  assert(parser.stats().peer_plaintext_keyset);
  parser.reset_stats();
  assert(!parser.stats().peer_plaintext_keyset);
  assert(parser.stats().frames_rx == 0);
}
