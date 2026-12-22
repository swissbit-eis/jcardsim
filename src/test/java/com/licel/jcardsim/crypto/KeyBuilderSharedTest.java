package com.licel.jcardsim.crypto;

import javacard.security.*;
import junit.framework.TestCase;

import static javacard.framework.JCSystem.*;
import static javacard.security.KeyBuilder.*;

public class KeyBuilderSharedTest extends TestCase {
    private static final byte PERSISTENT = MEMORY_TYPE_PERSISTENT;
    private static final short ZERO = 0, ONE = 1;

    public void testECKeyPair() {
        checkPair(ALG_TYPE_EC_FP_PARAMETERS, ALG_TYPE_EC_FP_PUBLIC, ALG_TYPE_EC_FP_PRIVATE, (short) 256);
        checkPair(ALG_TYPE_EC_F2M_PARAMETERS, ALG_TYPE_EC_F2M_PUBLIC, ALG_TYPE_EC_F2M_PRIVATE, (short) 163);
    }

    private void checkPair(byte parameters, byte publicType, byte privateType, short size) {
        Key domain = buildKey(parameters, PERSISTENT, size, false);
        assertFalse(domain.isInitialized());
        ECPublicKey pub = (ECPublicKey) buildKeyWithSharedDomain(publicType, PERSISTENT, domain, false);
        ECPrivateKey priv = (ECPrivateKey) buildKeyWithSharedDomain(privateType,
                MEMORY_TYPE_TRANSIENT_RESET, domain, false);
        assertEquals(size, priv.getSize());
        new KeyPair(pub, priv).genKeyPair();
        assertTrue(domain.isInitialized());
        assertTrue(pub.isInitialized());
        assertTrue(priv.isInitialized());
        priv.setK((short) 7);
        assertEquals(7, pub.getK());
        assertEquals(7, ((ECKey) domain).getK());
        ((ECKey) domain).setA(new byte[]{9}, ZERO, ONE);
        byte[] buffer = new byte[1];
        assertEquals(1, priv.getA(buffer, ZERO));
        assertEquals(9, buffer[0]);
        priv.clearKey();
        assertFalse(priv.isInitialized());
        assertTrue(pub.isInitialized());
        domain.clearKey();
        assertFalse(pub.isInitialized());
    }

    public void testDSAKeyPair() {
        Key domain = buildKey(ALG_TYPE_DSA_PARAMETERS, PERSISTENT, (short) 1024, false);
        PublicKey pub = (PublicKey) buildKeyWithSharedDomain(ALG_TYPE_DSA_PUBLIC, PERSISTENT, domain, false);
        PrivateKey priv = (PrivateKey) buildKeyWithSharedDomain(ALG_TYPE_DSA_PRIVATE,
                MEMORY_TYPE_TRANSIENT_RESET, domain, false);
        new KeyPair(pub, priv).genKeyPair();
        assertTrue(domain.isInitialized());
        assertTrue(priv.isInitialized());
        com.licel.jcardsim.base.SimulatorSystem.instance().reset();
        assertTrue(pub.isInitialized());
        assertFalse(priv.isInitialized());
    }

    public void testBinaryField() {
        Key domain = buildKey(ALG_TYPE_EC_F2M_PARAMETERS, PERSISTENT, (short) 163, false);
        ECPublicKey pub = (ECPublicKey) buildKeyWithSharedDomain(ALG_TYPE_EC_F2M_PUBLIC, PERSISTENT, domain, false);
        ((ECKey) domain).setFieldF2M((short) 3, (short) 6, (short) 7);
        byte[] field = new byte[21];
        assertEquals(21, pub.getField(field, ZERO));
        assertEquals(8, field[0]);
        assertEquals((byte) 0xc9, field[20]);
    }

    public void testDSA() {
        Key domain = buildKey(ALG_TYPE_DSA_PARAMETERS, PERSISTENT, (short) 1024, false);
        DSAPrivateKey first = (DSAPrivateKey) buildKeyWithSharedDomain(ALG_TYPE_DSA_PRIVATE, PERSISTENT, domain, false);
        DSAPrivateKey second = (DSAPrivateKey) buildKeyWithSharedDomain(ALG_TYPE_DSA_PRIVATE, PERSISTENT, domain, false);
        DSAPublicKey pub = (DSAPublicKey) buildKeyWithSharedDomain(ALG_TYPE_DSA_PUBLIC, PERSISTENT, domain, false);
        first.setP(new byte[]{23}, ZERO, ONE);
        second.setQ(new byte[]{11}, ZERO, ONE);
        pub.setG(new byte[]{2}, ZERO, ONE);
        assertTrue(domain.isInitialized());
        first.setX(new byte[]{3}, ZERO, ONE);
        assertTrue(first.isInitialized());
        assertFalse(second.isInitialized());
        second.setX(new byte[]{4}, ZERO, ONE);
        byte[] buffer = new byte[1];
        first.getX(buffer, ZERO);
        assertEquals(3, buffer[0]);
        first.clearKey();
        assertTrue(second.isInitialized());
    }

    public void testDH() {
        Key domain = buildKey(ALG_TYPE_DH_PARAMETERS, PERSISTENT, (short) 1024, false);
        DHPrivateKey priv = (DHPrivateKey) buildKeyWithSharedDomain(ALG_TYPE_DH_PRIVATE, PERSISTENT, domain, false);
        DHPublicKey pub = (DHPublicKey) buildKeyWithSharedDomain(ALG_TYPE_DH_PUBLIC,
                MEMORY_TYPE_TRANSIENT_DESELECT, domain, false);
        assertEquals(TYPE_DH_PUBLIC_TRANSIENT_DESELECT, pub.getType());
        priv.setP(new byte[]{23}, ZERO, ONE);
        pub.setG(new byte[]{2}, ZERO, ONE);
        pub.setY(new byte[]{8}, ZERO, ONE);
        assertTrue(pub.isInitialized());
        assertFalse(priv.isInitialized());
        domain.clearKey();
        assertFalse(pub.isInitialized());
    }

    public void testAlgorithmAndMemory() {
        assertEquals(TYPE_AES_TRANSIENT_RESET,
                buildKey(ALG_TYPE_AES, MEMORY_TYPE_TRANSIENT_RESET, LENGTH_AES_128, false).getType());
        assertEquals(TYPE_RSA_CRT_PRIVATE_TRANSIENT_DESELECT,
                buildKey(ALG_TYPE_RSA_CRT_PRIVATE, MEMORY_TYPE_TRANSIENT_DESELECT, (short) 1024, false).getType());
        assertEquals(TYPE_EC_FP_PRIVATE, buildKey(ALG_TYPE_EC_FP_PRIVATE, PERSISTENT, (short) 256, false).getType());
    }

    public void testInvalidDomains() {
        reject(null);
        reject(buildKey(TYPE_EC_FP_PRIVATE, (short) 256, false));
        reject(buildKey(ALG_TYPE_EC_F2M_PARAMETERS, PERSISTENT, (short) 163, false));
        reject(buildKey(ALG_TYPE_DSA_PARAMETERS, PERSISTENT, (short) 1024, false));
    }

    private void reject(Key domain) {
        try {
            buildKeyWithSharedDomain(ALG_TYPE_EC_FP_PUBLIC, PERSISTENT, domain, false);
            fail();
        } catch (CryptoException e) {
            assertEquals(CryptoException.NO_SUCH_ALGORITHM, e.getReason());
        }
    }
}
