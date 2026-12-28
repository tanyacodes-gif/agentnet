#include "crypto.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <memory>
#include <stdexcept>
#include <vector>

namespace crypto {
namespace {

using Bytes = std::vector<unsigned char>;

std::string to_hex(const unsigned char* d, size_t n) {
    static const char* k = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(k[d[i] >> 4]);
        s.push_back(k[d[i] & 15]);
    }
    return s;
}

int nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

// Returns empty vector on malformed input.
Bytes from_hex(const std::string& h) {
    Bytes out;
    if (h.size() % 2) return out;
    for (size_t i = 0; i < h.size(); i += 2) {
        int a = nib(h[i]), b = nib(h[i + 1]);
        if (a < 0 || b < 0) return {};
        out.push_back(static_cast<unsigned char>(a * 16 + b));
    }
    return out;
}

Bytes sha256_raw(const std::string& data) {
    Bytes md(EVP_MAX_MD_SIZE);
    unsigned len = 0;
    EVP_Digest(data.data(), data.size(), md.data(), &len, EVP_sha256(), nullptr);
    md.resize(len);
    return md;
}

struct PkeyDeleter { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct CtxDeleter { void operator()(EVP_MD_CTX* c) const { EVP_MD_CTX_free(c); } };
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;
using CtxPtr = std::unique_ptr<EVP_MD_CTX, CtxDeleter>;

}  // namespace

std::string sha256_hex(const std::string& data) {
    Bytes d = sha256_raw(data);
    return to_hex(d.data(), d.size());
}

std::string fp(const std::string& hex) { return hex.substr(0, 8); }

KeyPair from_seed(const std::string& seed) {
    Bytes raw = sha256_raw("agentnet-seed|" + seed);  // 32 bytes
    PkeyPtr pk(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, raw.data(), raw.size()));
    if (!pk) throw std::runtime_error("ed25519 key creation failed");
    unsigned char pub[32];
    size_t publen = sizeof(pub);
    if (EVP_PKEY_get_raw_public_key(pk.get(), pub, &publen) != 1) throw std::runtime_error("pubkey export failed");
    return {to_hex(pub, publen), to_hex(raw.data(), raw.size())};
}

KeyPair generate() {
    unsigned char r[32];
    if (RAND_bytes(r, sizeof(r)) != 1) throw std::runtime_error("RAND_bytes failed");
    return from_seed("random|" + to_hex(r, sizeof(r)));
}

std::string sign(const std::string& priv_hex, const std::string& message) {
    Bytes raw = from_hex(priv_hex);
    if (raw.size() != 32) throw std::runtime_error("bad private key");
    PkeyPtr pk(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, raw.data(), raw.size()));
    CtxPtr ctx(EVP_MD_CTX_new());
    if (!pk || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pk.get()) != 1)
        throw std::runtime_error("sign init failed");
    unsigned char sig[64];
    size_t siglen = sizeof(sig);
    if (EVP_DigestSign(ctx.get(), sig, &siglen, reinterpret_cast<const unsigned char*>(message.data()),
                       message.size()) != 1)
        throw std::runtime_error("sign failed");
    return to_hex(sig, siglen);
}

bool verify(const std::string& pub_hex, const std::string& message, const std::string& sig_hex) {
    Bytes pub = from_hex(pub_hex), sig = from_hex(sig_hex);
    if (pub.size() != 32 || sig.size() != 64) return false;
    PkeyPtr pk(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size()));
    CtxPtr ctx(EVP_MD_CTX_new());
    if (!pk || !ctx || EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pk.get()) != 1) return false;
    return EVP_DigestVerify(ctx.get(), sig.data(), sig.size(), reinterpret_cast<const unsigned char*>(message.data()),
                            message.size()) == 1;
}

}  // namespace crypto
