/*
 * HMAC-SHA512 KDF (RFC 5295) and HKDF-Expand(SHA512) (RFC 5869)
 * Copyright (c) 2014-2017, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "sha512.h"

#include "crypto.h"

/**
 * sha512_prf - SHA512-based Key derivation function (IEEE 802.11ac, 11.6.1.7.2)
 * @key: Key for KDF
 * @key_len: Length of the key in bytes
 * @label: A unique label for each purpose of the PRF
 * @data: Extra data to bind into the key
 * @data_len: Length of the data
 * @buf: Buffer for the generated pseudo-random key
 * @buf_len: Number of bytes of key to generate
 * Returns: 0 on success, -1 on failure
 *
 * This function is used to derive new, cryptographically separate keys from a
 * given key.
 */
int sha512_prf(
    const u8 *key,
    size_t key_len,
    const char *label,
    const u8 *data,
    size_t data_len,
    u8 *buf,
    size_t buf_len)
{
    return sha512_prf_bits(
        key,
        key_len,
        label,
        data,
        data_len,
        buf,
        buf_len * 8);
}

/**
 * sha512_prf_bits - IEEE Std 802.11ac-2013, 11.6.1.7.2 Key derivation function
 * @key: Key for KDF
 * @key_len: Length of the key in bytes
 * @label: A unique label for each purpose of the PRF
 * @data: Extra data to bind into the key
 * @data_len: Length of the data
 * @buf: Buffer for the generated pseudo-random key
 * @buf_len: Number of bits of key to generate
 * Returns: 0 on success, -1 on failure
 *
 * This function is used to derive new, cryptographically separate keys from a
 * given key. If the requested buf_len is not divisible by eight, the least
 * significant 1-7 bits of the last octet in the output are not part of the
 * requested output.
 */
int sha512_prf_bits(
    const u8 *key,
    size_t key_len,
    const char *label,
    const u8 *data,
    size_t data_len,
    u8 *buf,
    size_t buf_len_bits)
{
    u16 counter = 1;
    size_t pos, plen;
    u8 hash[SHA512_MAC_LEN];
    const u8 *addr[4];
    size_t len[4];
    u8 counter_le[2], length_le[2];
    size_t buf_len = (buf_len_bits + 7) / 8;
    addr[0] = counter_le;
    len[0] = 2;
    addr[1] = (u8 *)label;
    len[1] = os_strlen(label);
    addr[2] = data;
    len[2] = data_len;
    addr[3] = length_le;
    len[3] = sizeof(length_le);
    PUT_LE16(length_le, (u16)buf_len_bits);
    pos = 0;
    while (pos < buf_len)
    {
        plen = buf_len - pos;
        PUT_LE16(counter_le, counter);
        if (plen >= SHA512_MAC_LEN)
        {
            if (hmac_sha512_vector(key, key_len, 4, addr, len, &buf[pos]) < 0)
            {
                return -1;
            }
            pos += SHA512_MAC_LEN;
        }
        else
        {
            if (hmac_sha512_vector(key, key_len, 4, addr, len, hash) < 0)
            {
                return -1;
            }
            os_memcpy(&buf[pos], hash, plen);
            pos += plen;
            break;
        }
        counter++;
    }
    /*
     * Mask out unused bits in the last octet if it does not use all the
     * bits.
     */
    if (buf_len_bits % 8)
    {
        u8 mask = 0xff << (8 - buf_len_bits % 8);
        buf[pos - 1] &= mask;
    }
    forced_memzero(hash, sizeof(hash));
    return 0;
}

/**
 * hmac_sha512_kdf - HMAC-SHA512 based KDF (RFC 5295)
 * @secret: Key for KDF
 * @secret_len: Length of the key in bytes
 * @label: A unique label for each purpose of the KDF or %NULL to select
 *	RFC 5869 HKDF-Expand() with arbitrary seed (= info)
 * @seed: Seed value to bind into the key
 * @seed_len: Length of the seed
 * @out: Buffer for the generated pseudo-random key
 * @outlen: Number of bytes of key to generate
 * Returns: 0 on success, -1 on failure.
 *
 * This function is used to derive new, cryptographically separate keys from a
 * given key in ERP. This KDF is defined in RFC 5295, Chapter 3.1.2. When used
 * with label = NULL and seed = info, this matches HKDF-Expand() defined in
 * RFC 5869, Chapter 2.3.
 */
int hmac_sha512_kdf(
    const u8 *secret,
    size_t secret_len,
    const char *label,
    const u8 *seed,
    size_t seed_len,
    u8 *out,
    size_t outlen)
{
    u8 T[SHA512_MAC_LEN];
    u8 iter = 1;
    const unsigned char *addr[4];
    size_t len[4];
    size_t pos, clen;
    addr[0] = T;
    len[0] = SHA512_MAC_LEN;
    if (label)
    {
        addr[1] = (const unsigned char *)label;
        len[1] = os_strlen(label) + 1;
    }
    else
    {
        addr[1] = (const u8 *)"";
        len[1] = 0;
    }
    addr[2] = seed;
    len[2] = seed_len;
    addr[3] = &iter;
    len[3] = 1;
    if (hmac_sha512_vector(secret, secret_len, 3, &addr[1], &len[1], T) < 0)
    {
        return -1;
    }
    pos = 0;
    for (;;)
    {
        clen = outlen - pos;
        if (clen > SHA512_MAC_LEN)
        {
            clen = SHA512_MAC_LEN;
        }
        os_memcpy(out + pos, T, clen);
        pos += clen;
        if (pos == outlen)
        {
            break;
        }
        if (iter == 255)
        {
            os_memset(out, 0, outlen);
            forced_memzero(T, SHA512_MAC_LEN);
            return -1;
        }
        iter++;
        if (hmac_sha512_vector(secret, secret_len, 4, addr, len, T) < 0)
        {
            os_memset(out, 0, outlen);
            forced_memzero(T, SHA512_MAC_LEN);
            return -1;
        }
    }
    forced_memzero(T, SHA512_MAC_LEN);
    return 0;
}
