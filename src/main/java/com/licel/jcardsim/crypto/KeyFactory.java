/*
 * Copyright 2015 Licel Corporation.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.licel.jcardsim.crypto;

import javacard.framework.JCSystem;
import javacard.security.CryptoException;
import javacard.security.Key;
import javacard.security.KeyBuilder;

import static javacard.security.KeyBuilder.*;

/** Construction helpers called from the rewritten javacard.security.KeyBuilder. */
public final class KeyFactory {
    private KeyFactory() {
    }

    public static Key build(byte algorithm, byte memory, short size, boolean encrypted, Key domain) {
        if (encrypted || size <= 0 || (memory != JCSystem.MEMORY_TYPE_PERSISTENT
                && memory != JCSystem.MEMORY_TYPE_TRANSIENT_RESET
                && memory != JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT)) {
            CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
        }
        if (domain != null && !matches(algorithm, domain)) {
            CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
        }
        try {
            return create(algorithm, memory, size, domain);
        } catch (CryptoException e) {
            if (e.getReason() == CryptoException.ILLEGAL_VALUE) {
                CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
            }
            throw e;
        }
    }

    private static boolean matches(byte algorithm, Key domain) {
        switch (algorithm) {
            case ALG_TYPE_EC_FP_PUBLIC:
            case ALG_TYPE_EC_FP_PRIVATE:
                return domain.getClass() == ECKeyImpl.Parameters.class && domain.getType() == ALG_TYPE_EC_FP_PARAMETERS;
            case ALG_TYPE_EC_F2M_PUBLIC:
            case ALG_TYPE_EC_F2M_PRIVATE:
                return domain.getClass() == ECKeyImpl.Parameters.class && domain.getType() == ALG_TYPE_EC_F2M_PARAMETERS;
            case ALG_TYPE_DSA_PUBLIC:
            case ALG_TYPE_DSA_PRIVATE:
                return domain.getClass() == DSAKeyImpl.class && domain.getType() == ALG_TYPE_DSA_PARAMETERS;
            case ALG_TYPE_DH_PUBLIC:
            case ALG_TYPE_DH_PRIVATE:
                return domain.getClass() == DHKeyImpl.class && domain.getType() == ALG_TYPE_DH_PARAMETERS;
            default:
                return false;
        }
    }

    private static byte type(byte memory, byte persistent, byte reset, byte deselect) {
        switch (memory) {
            case JCSystem.MEMORY_TYPE_TRANSIENT_RESET:
                return reset;
            case JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT:
                return deselect;
            default:
                return persistent;
        }
    }

    private static Key create(byte algorithm, byte memory, short size, Key domain) {
        byte type;
        switch (algorithm) {
            case ALG_TYPE_EC_FP_PARAMETERS:
            case ALG_TYPE_EC_F2M_PARAMETERS:
                return new ECKeyImpl.Parameters(algorithm, size, memory);
            case ALG_TYPE_DSA_PARAMETERS:
                return new DSAKeyImpl(algorithm, size, memory, null);
            case ALG_TYPE_DH_PARAMETERS:
                return new DHKeyImpl(algorithm, size, memory, null);
            case ALG_TYPE_AES:
                type = type(memory, TYPE_AES, TYPE_AES_TRANSIENT_RESET,
                        TYPE_AES_TRANSIENT_DESELECT);
                return KeyBuilder.buildKey(type, size, false);
            case ALG_TYPE_DES:
                type = type(memory, TYPE_DES, TYPE_DES_TRANSIENT_RESET,
                        TYPE_DES_TRANSIENT_DESELECT);
                return KeyBuilder.buildKey(type, size, false);
            case ALG_TYPE_HMAC:
                type = type(memory, TYPE_HMAC, TYPE_HMAC_TRANSIENT_RESET,
                        TYPE_HMAC_TRANSIENT_DESELECT);
                return KeyBuilder.buildKey(type, size, false);
            case ALG_TYPE_KOREAN_SEED:
                type = type(memory, TYPE_KOREAN_SEED, TYPE_KOREAN_SEED_TRANSIENT_RESET,
                        TYPE_KOREAN_SEED_TRANSIENT_DESELECT);
                return KeyBuilder.buildKey(type, size, false);
            case ALG_TYPE_RSA_PUBLIC:
                type = TYPE_RSA_PUBLIC;
                return new RSAKeyImpl(type, size, memory);
            case ALG_TYPE_RSA_PRIVATE:
                type = type(memory, TYPE_RSA_PRIVATE, TYPE_RSA_PRIVATE_TRANSIENT_RESET,
                        TYPE_RSA_PRIVATE_TRANSIENT_DESELECT);
                return new RSAKeyImpl(type, size, memory);
            case ALG_TYPE_RSA_CRT_PRIVATE:
                type = type(memory, TYPE_RSA_CRT_PRIVATE, TYPE_RSA_CRT_PRIVATE_TRANSIENT_RESET,
                        TYPE_RSA_CRT_PRIVATE_TRANSIENT_DESELECT);
                return new RSAPrivateCrtKeyImpl(type, size, memory);
            case ALG_TYPE_EC_FP_PUBLIC:
                type = TYPE_EC_FP_PUBLIC;
                return domain == null ? new ECPublicKeyImpl(type, size, memory)
                        : new ECPublicKeyImpl(type, memory, (ECKeyImpl.Parameters) domain);
            case ALG_TYPE_EC_FP_PRIVATE:
                type = type(memory, TYPE_EC_FP_PRIVATE, TYPE_EC_FP_PRIVATE_TRANSIENT_RESET,
                        TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT);
                return domain == null ? new ECPrivateKeyImpl(type, size, memory)
                        : new ECPrivateKeyImpl(type, memory, (ECKeyImpl.Parameters) domain);
            case ALG_TYPE_EC_F2M_PUBLIC:
                type = TYPE_EC_F2M_PUBLIC;
                return domain == null ? new ECPublicKeyImpl(type, size, memory)
                        : new ECPublicKeyImpl(type, memory, (ECKeyImpl.Parameters) domain);
            case ALG_TYPE_EC_F2M_PRIVATE:
                type = type(memory, TYPE_EC_F2M_PRIVATE, TYPE_EC_F2M_PRIVATE_TRANSIENT_RESET,
                        TYPE_EC_F2M_PRIVATE_TRANSIENT_DESELECT);
                return domain == null ? new ECPrivateKeyImpl(type, size, memory)
                        : new ECPrivateKeyImpl(type, memory, (ECKeyImpl.Parameters) domain);
            case ALG_TYPE_DSA_PUBLIC:
                type = TYPE_DSA_PUBLIC;
                return new DSAPublicKeyImpl(type, size, memory, (DSAKeyImpl) domain);
            case ALG_TYPE_DSA_PRIVATE:
                type = type(memory, TYPE_DSA_PRIVATE, TYPE_DSA_PRIVATE_TRANSIENT_RESET,
                        TYPE_DSA_PRIVATE_TRANSIENT_DESELECT);
                return new DSAPrivateKeyImpl(type, size, memory, (DSAKeyImpl) domain);
            case ALG_TYPE_DH_PUBLIC:
                type = type(memory, TYPE_DH_PUBLIC, TYPE_DH_PUBLIC_TRANSIENT_RESET,
                        TYPE_DH_PUBLIC_TRANSIENT_DESELECT);
                return new DHPublicKeyImpl(type, size, memory, (DHKeyImpl) domain);
            case ALG_TYPE_DH_PRIVATE:
                type = type(memory, TYPE_DH_PRIVATE, TYPE_DH_PRIVATE_TRANSIENT_RESET,
                        TYPE_DH_PRIVATE_TRANSIENT_DESELECT);
                return new DHPrivateKeyImpl(type, size, memory, (DHKeyImpl) domain);
            default:
                CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
                return null;
        }
    }
}
