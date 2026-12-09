/*
 * Copyright (c) 2019 eliboa
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "NxCrypto.h"

NxCrypto::NxCrypto(char* crypto, char* tweak)
{
    sector_size = CLUSTER_SIZE;

    std::vector<unsigned char> crypto_key = hex_string::decode(crypto);
    std::vector<unsigned char> tweak_key = hex_string::decode(tweak); 

    assert(crypto_key.size() == 16);
    assert(tweak_key.size() == 16);

    unsigned char key[32];
    memcpy(key + 0, crypto_key.data(), 16);
    memcpy(key + 16, tweak_key.data(), 16);

    ectx = EVP_CIPHER_CTX_new();
    assert(ectx);
    assert(EVP_EncryptInit_ex(ectx, EVP_aes_128_xts(), nullptr, key, nullptr));
    assert(EVP_CIPHER_CTX_set_padding(ectx, 0));

    dctx = EVP_CIPHER_CTX_new();
    assert(dctx);
    assert(EVP_DecryptInit_ex(dctx, EVP_aes_128_xts(), nullptr, key, nullptr));
    assert(EVP_CIPHER_CTX_set_padding(dctx, 0));
}

NxCrypto::~NxCrypto()
{
    EVP_CIPHER_CTX_free(ectx);
    EVP_CIPHER_CTX_free(dctx);
}

// Create tweak
void NxCrypto::create_tweak(unsigned char* tweak, size_t offset)
{
    uint64_t roffset = _byteswap_uint64(offset);

    memset(tweak, 0, 16);
    memcpy(tweak + 16 - sizeof(roffset), &roffset, sizeof(roffset));
}

// XTS-AES decrypt cluster
void NxCrypto::decrypt(unsigned char* data, size_t offset) 
{
    int outl, outl2;

    unsigned char tweak[16];
    create_tweak(tweak, offset);

    assert(EVP_DecryptInit_ex(dctx, nullptr, nullptr, nullptr, tweak));
    assert(EVP_DecryptUpdate(dctx, data, &outl, data, (int)sector_size));
    assert(EVP_DecryptFinal(dctx, &data[outl], &outl2));
    assert(outl + outl2 == sector_size);
}

// XTS-AES encrypt cluster
void NxCrypto::encrypt(unsigned char* data, size_t offset) 
{    
    int outl, outl2;

    unsigned char tweak[16];
    create_tweak(tweak, offset);

    assert(EVP_EncryptInit_ex(ectx, nullptr, nullptr, nullptr, tweak));
    assert(EVP_EncryptUpdate(ectx, data, &outl, data, (int)sector_size));
    assert(EVP_EncryptFinal(ectx, &data[outl], &outl2));
    assert(outl + outl2 == sector_size);
}
