// Thin Ed25519 / SHA-256 wrapper over OpenSSL EVP. Keys and signatures are hex strings.
#pragma once
#include <string>

namespace crypto {

struct KeyPair {
    std::string pub_hex;   // 32-byte public key, hex
    std::string priv_hex;  // 32-byte private seed, hex
};

// Deterministic key pair from a seed string (used so demo identities are stable between runs).
KeyPair from_seed(const std::string& seed);
// Random key pair.
KeyPair generate();

std::string sign(const std::string& priv_hex, const std::string& message);
bool verify(const std::string& pub_hex, const std::string& message, const std::string& sig_hex);

std::string sha256_hex(const std::string& data);
// First 8 hex chars of a hex string: a human-friendly fingerprint.
std::string fp(const std::string& hex);

}  // namespace crypto
