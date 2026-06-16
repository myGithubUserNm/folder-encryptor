package com.encrypt;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.*;
import java.security.spec.InvalidKeySpecException;

/**
 * 加密引擎：基于密码派生 AES-256-GCM 密钥。
 *
 * 文件加密格式（字节布局）：
 * ┌─────────────┬──────────────────────────────────────────┐
 * │ IV (12字节) │ 密文 + GCM认证标签 (16字节)               │
 * └─────────────┴──────────────────────────────────────────┘
 *
 * 密钥派生：PBKDF2WithHmacSHA256，使用全局 salt（存储于加密目录根）。
 */
public class CryptoEngine {

    // ── 算法常量 ─────────────────────────────────────────────
    private static final String ALGORITHM        = "AES/GCM/NoPadding";
    private static final String KEY_DERIVATION   = "PBKDF2WithHmacSHA256";
    private static final int    KEY_BITS         = 256;
    private static final int    IV_LENGTH_BYTES  = 12;   // GCM 推荐 96-bit IV
    private static final int    TAG_LENGTH_BITS  = 128;  // GCM 认证标签长度
    private static final int    PBKDF2_ITERATIONS = 310_000; // OWASP 2023 推荐值
    private static final int    SALT_LENGTH_BYTES = 16;

    private final SecretKey secretKey;
    private final SecureRandom rng = new SecureRandom();

    // ── 构造函数 ──────────────────────────────────────────────

    /**
     * 用现有 salt 初始化（解密时使用，salt 从加密目录读取）。
     */
    public CryptoEngine(char[] password, byte[] salt)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        this.secretKey = deriveKey(password, salt);
    }

    // ── 公开接口 ──────────────────────────────────────────────

    /**
     * 生成随机 salt（加密时使用）。
     */
    public static byte[] generateSalt() {
        byte[] salt = new byte[SALT_LENGTH_BYTES];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    /**
     * 加密字节数组，返回 [IV | 密文+Tag]。
     */
    public byte[] encrypt(byte[] plaintext) throws GeneralSecurityException {
        byte[] iv = new byte[IV_LENGTH_BYTES];
        rng.nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey,
                new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        byte[] ciphertext = cipher.doFinal(plaintext);

        // 组装 IV + 密文
        byte[] result = new byte[IV_LENGTH_BYTES + ciphertext.length];
        System.arraycopy(iv, 0, result, 0, IV_LENGTH_BYTES);
        System.arraycopy(ciphertext, 0, result, IV_LENGTH_BYTES, ciphertext.length);
        return result;
    }

    /**
     * 解密字节数组（输入格式 [IV | 密文+Tag]）。
     */
    public byte[] decrypt(byte[] ivAndCiphertext) throws GeneralSecurityException {
        if (ivAndCiphertext.length < IV_LENGTH_BYTES + 16) {
            throw new IllegalArgumentException("数据太短，不是有效的加密文件");
        }

        byte[] iv         = new byte[IV_LENGTH_BYTES];
        byte[] ciphertext = new byte[ivAndCiphertext.length - IV_LENGTH_BYTES];
        System.arraycopy(ivAndCiphertext, 0, iv, 0, IV_LENGTH_BYTES);
        System.arraycopy(ivAndCiphertext, IV_LENGTH_BYTES, ciphertext, 0, ciphertext.length);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(Cipher.DECRYPT_MODE, secretKey,
                new GCMParameterSpec(TAG_LENGTH_BITS, iv));
        return cipher.doFinal(ciphertext); // 认证失败会抛 AEADBadTagException
    }

    // ── 私有方法 ──────────────────────────────────────────────

    private SecretKey deriveKey(char[] password, byte[] salt)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance(KEY_DERIVATION);
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, KEY_BITS);
        try {
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            spec.clearPassword(); // 清除内存中的密码
        }
    }
}
