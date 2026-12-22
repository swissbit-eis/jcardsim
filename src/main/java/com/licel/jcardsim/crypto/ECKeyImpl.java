/*
 * Copyright 2011 Licel LLC.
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

import java.math.BigInteger;
import java.security.SecureRandom;
import javacard.framework.JCSystem;
import javacard.security.CryptoException;
import javacard.security.ECKey;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import org.bouncycastle.asn1.sec.SECNamedCurves;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.KeyGenerationParameters;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECKeyGenerationParameters;
import org.bouncycastle.crypto.params.ECKeyParameters;
import org.bouncycastle.math.ec.ECCurve;

/**
 * Base class for
 * <code>ECPublicKeyImpl/ECPrivateKeyImpl</code> on BouncyCastle CryptoAPI.
 *
 * @see ECKey
 */
public abstract class ECKeyImpl extends KeyImpl implements ECKey {

    private final Domain domain;
    private final boolean shared;

    private static final class Domain {
        final ByteContainer a, b, g, r, fp;
        final short[] values;
        static final int K = 0, E1 = 1, E2 = 2, E3 = 3, HAS_K = 4;

        Domain(byte memory) {
            a = new ByteContainer(memory);
            b = new ByteContainer(memory);
            g = new ByteContainer(memory);
            r = new ByteContainer(memory);
            fp = new ByteContainer(memory);
            values = memory == JCSystem.MEMORY_TYPE_PERSISTENT ? new short[5]
                    : JCSystem.makeTransientShortArray((short) 5, memory == JCSystem.MEMORY_TYPE_TRANSIENT_RESET
                            ? JCSystem.CLEAR_ON_RESET : JCSystem.CLEAR_ON_DESELECT);
        }
    }

    static final class Parameters extends ECKeyImpl {
        Parameters(byte type, short size, byte memory) {
            super(type, size, memory, null);
        }

        public boolean isInitialized() {
            return isDomainParametersInitialized();
        }

        public CipherParameters getParameters() {
            return new ECKeyParameters(false, getDomainParameters()) { };
        }

        public void setParameters(CipherParameters parameters) {
            setDomainParameters(((ECKeyParameters) parameters).getParameters());
        }
    }

    ECKeyImpl(byte type, ECKeyImpl parameters) {
        this.type = type;
        size = parameters.getSize();
        domain = parameters.domain;
        shared = true;
    }

    /**
     * Construct not-initialized ecc key
     *
     * @param keyType - key type
     * @param keySize - key size in bits
     * @see KeyPair
     * @see KeyBuilder
     */
    public ECKeyImpl(byte keyType, short keySize) {
        this(
            keyType,
            keySize,
            JCSystem.MEMORY_TYPE_PERSISTENT,
            getDefaultsDomainParameters(keyType, keySize));
    }

    public ECKeyImpl(byte keyType, short keySize, byte memoryType) {
        this(keyType, keySize, memoryType, getDefaultsDomainParameters(keyType, keySize));
    }

    public ECKeyImpl(
            byte keyType, short keySize, byte memoryType, ECDomainParameters domainParameters) {
        this.size = keySize;
        this.type = keyType;
        domain = new Domain(memoryType);
        shared = false;
        if (domainParameters != null) {
            setDomainParameters(domainParameters);
        }
    }

    /**
     * Construct and initialize ecc key with ECKeyParameters. Use in KeyPairImpl
     *
     * @see KeyPair
     * @see ECKeyParameters
     * @param parameters key params from BouncyCastle API
     */
    public ECKeyImpl(ECKeyParameters parameters) {
    this(
        getPersistentKeyType(parameters),
        (short) parameters.getParameters().getCurve().getFieldSize(),
        JCSystem.MEMORY_TYPE_PERSISTENT,
        parameters.getParameters());
  }

  private static byte getPersistentKeyType(ECKeyParameters parameters) {
    return parameters.isPrivate()
        ? (parameters.getParameters().getCurve() instanceof ECCurve.F2m
            ? KeyBuilder.TYPE_EC_F2M_PRIVATE
            : KeyBuilder.TYPE_EC_FP_PRIVATE)
        : (parameters.getParameters().getCurve() instanceof ECCurve.F2m
            ? KeyBuilder.TYPE_EC_F2M_PUBLIC
            : KeyBuilder.TYPE_EC_FP_PUBLIC);
    }

    public void clearKey() {
        if (shared) {
            return;
        }
        domain.a.clear();
        domain.b.clear();
        domain.g.clear();
        domain.r.clear();
        domain.fp.clear();
        java.util.Arrays.fill(domain.values, (short) 0);
    }

    protected boolean isDomainParametersInitialized() {
        return (domain.a.isInitialized() && domain.b.isInitialized() && domain.g.isInitialized() && domain.r.isInitialized()
                && domain.values[Domain.HAS_K] != 0 && (domain.fp.isInitialized() || domain.values[Domain.E1] != 0));
    }    

    public void setFieldFP(byte[] buffer, short offset, short length) throws CryptoException {
        domain.fp.setBytes(buffer, offset, length);
        domain.values[Domain.E1] = 0;
    }

    public void setFieldF2M(short e) throws CryptoException {
        setFieldF2M(e, (short) 0, (short) 0);
    }

    public void setFieldF2M(short e1, short e2, short e3) throws CryptoException {
        domain.fp.clear();
        domain.values[Domain.E1] = e1;
        domain.values[Domain.E2] = e2;
        domain.values[Domain.E3] = e3;
    }

    public void setA(byte[] buffer, short offset, short length) throws CryptoException {
        domain.a.setBytes(buffer, offset, length);
    }

    public void setB(byte[] buffer, short offset, short length) throws CryptoException {
        domain.b.setBytes(buffer, offset, length);
    }

    public void setG(byte[] buffer, short offset, short length) throws CryptoException {
        domain.g.setBytes(buffer, offset, length);
    }

    public void setR(byte[] buffer, short offset, short length) throws CryptoException {
        domain.r.setBytes(buffer, offset, length);
    }

    public void setK(short K) {
        domain.values[Domain.K] = K;
        domain.values[Domain.HAS_K] = 1;
    }

    public short getField(byte[] buffer, short offset) throws CryptoException {
        if (domain.values[Domain.E1] != 0) {
            BigInteger polynomial = BigInteger.ONE.setBit(size).setBit(domain.values[Domain.E1])
                    .setBit(domain.values[Domain.E2]).setBit(domain.values[Domain.E3]);
            return new ByteContainer(polynomial).getBytes(buffer, offset);
        }
        return domain.fp.getBytes(buffer, offset);
    }

    public short getA(byte[] buffer, short offset) throws CryptoException {
        return domain.a.getBytes(buffer, offset);
    }

    public short getB(byte[] buffer, short offset) throws CryptoException {
        return domain.b.getBytes(buffer, offset);
    }

    public short getG(byte[] buffer, short offset) throws CryptoException {
        return domain.g.getBytes(buffer, offset);
    }

    public short getR(byte[] buffer, short offset) throws CryptoException {
        return domain.r.getBytes(buffer, offset);
    }

    public short getK() throws CryptoException {
        if (domain.values[Domain.HAS_K] == 0) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        return domain.values[Domain.K];
    }

    /**
     * Get
     * <code>ECDomainParameters</code>
     *
     * @return parameters for use with BouncyCastle API
     * @see ECDomainParameters
     */
    public ECDomainParameters getDomainParameters() {
        if (!isDomainParametersInitialized()) {
            CryptoException.throwIt(CryptoException.UNINITIALIZED_KEY);
        }
        ECCurve curve = null;
        if (domain.fp.isInitialized()) {
            curve = new ECCurve.Fp(domain.fp.getBigInteger(), domain.a.getBigInteger(), domain.b.getBigInteger());
        } else {
            curve = new ECCurve.F2m(size, domain.values[Domain.E1], domain.values[Domain.E2],
                    domain.values[Domain.E3], domain.a.getBigInteger(), domain.b.getBigInteger(),
                    domain.r.getBigInteger(), BigInteger.valueOf(domain.values[Domain.K]));
        }
        return new ECDomainParameters(curve, curve.decodePoint(domain.g.getBytes(JCSystem.CLEAR_ON_RESET)),
                domain.r.getBigInteger(), BigInteger.valueOf(domain.values[Domain.K]));
    }

    /**
     * Set
     * <code>ECDomainParameters</code> for EC curve
     *
     * @param parameters
     * @see ECDomainParameters
     */
    final void setDomainParameters(ECDomainParameters parameters) {
        domain.a.setBigInteger(parameters.getCurve().getA().toBigInteger());
        domain.b.setBigInteger(parameters.getCurve().getB().toBigInteger());
        // generator
        domain.g.setBytes(parameters.getG().getEncoded(false));
        // order
        domain.r.setBigInteger(parameters.getN());
        // cofactor
        setK(parameters.getH().shortValue());
        if (parameters.getCurve() instanceof ECCurve.Fp) {
            ECCurve.Fp ecfp = (ECCurve.Fp) parameters.getCurve();
            domain.values[Domain.E1] = 0;
            domain.fp.setBigInteger(ecfp.getQ());
        } else {
            ECCurve.F2m ecf2m = (ECCurve.F2m) parameters.getCurve();
            setFieldF2M((short) ecf2m.getK1(), (short) ecf2m.getK2(), (short) ecf2m.getK3());
        }
    }

    /**
     * Get
     * <code>ECKeyGenerationParameters</code>
     *
     * @param rnd Secure Random Generator
     * @return parameters for use with BouncyCastle API
     */
    public KeyGenerationParameters getKeyGenerationParameters(SecureRandom rnd) {
        if (isDomainParametersInitialized()) {
            return new ECKeyGenerationParameters(getDomainParameters(), rnd);
        }
        return new ECKeyGenerationParameters(getDefaultsDomainParameters(type, size), rnd);
    }

    /**
     * Get default
     * <code>ECKeyGenerationParameters</code>
     *
     * @param algorithm
     * @param keySize key size in bits
     * @param rnd Secure Random Generator
     * @return parameters for use with BouncyCastle API
     */
    static KeyGenerationParameters getDefaultKeyGenerationParameters(byte algorithm, short keySize, SecureRandom rnd) {
        byte keyType = algorithm == KeyPair.ALG_EC_FP ? KeyBuilder.TYPE_EC_FP_PUBLIC : KeyBuilder.TYPE_EC_F2M_PUBLIC;
        return new ECKeyGenerationParameters(getDefaultsDomainParameters(keyType, keySize), rnd);
    }

  /**
   * Get defaults <code>ECDomainParameters</code> for EC curve (see <a
   * href="http://www.secg.org/collateral/sec2_final.pdf">here</a>)
   *
   * @param keyType
   * @param keySize
   * @return parameters for use with BouncyCastle API
   * @see ECDomainParameters
   */
  static ECDomainParameters getDefaultsDomainParameters(byte keyType, short keySize) {
        String curveName = "";
        switch (keySize) {
            case 113:
            case 131:
            case 163:
            case 193:
            case 233:
            case 283:
            case 409:
            case 571:
                if (keyType != KeyBuilder.TYPE_EC_F2M_PRIVATE && keyType != KeyBuilder.TYPE_EC_F2M_PUBLIC
                        && keyType != KeyBuilder.TYPE_EC_F2M_PRIVATE_TRANSIENT_RESET
                        && keyType != KeyBuilder.TYPE_EC_F2M_PRIVATE_TRANSIENT_DESELECT) {
                    CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
                }
                curveName = "sect" + keySize + "r1";
                break;
            case 112:
            case 128:
            case 160:
            case 192:
            case 224:
            case 256:
            case 384:
            case 521:
                if (keyType != KeyBuilder.TYPE_EC_FP_PRIVATE
                    && keyType != KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_RESET
                    && keyType != KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT
                    && keyType != KeyBuilder.TYPE_EC_FP_PUBLIC) {
                    CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
                }
                curveName = "secp" + keySize + "r1";
                break;
            default:
                CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);
                break;
        }
        X9ECParameters x9params = SECNamedCurves.getByName(curveName);
        return new ECDomainParameters(
                x9params.getCurve(),
                x9params.getG(), // G
                x9params.getN(), x9params.getH(), x9params.getSeed());
    }
    public void copyDomainParametersFrom(ECKey eckey) throws CryptoException {
        throw new UnsupportedOperationException("Not supported yet.");
    }
}
