package com.example.fipsjasypt;

import org.jasypt.encryption.StringEncryptor;
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

@Configuration
public class JasyptFipsConfig {

    @Value("${jasypt.encryptor.password}")
    private String password;

    @Bean(name = "jasyptStringEncryptor")
    public StringEncryptor stringEncryptor() {
        FipsSplitPBEStringEncryptor encryptor = new FipsSplitPBEStringEncryptor();
        encryptor.setPassword(password);
        encryptor.setProviderName("SunPKCS11-NSS-FIPS"); // Set your FIPS provider here
        encryptor.initialize();
        return encryptor;
    }

    public static class FipsSplitPBEStringEncryptor extends StandardPBEStringEncryptor {

        private static final int SALT_LENGTH = 16;
        private static final int IV_LENGTH = 12;
        private static final int GCM_TAG_LENGTH = 128;
        private static final int ITERATION_COUNT = 10000;
        private static final int KEY_LENGTH = 256;
        private static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
        private static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";

        @Override
        protected byte[] encryptInternal(byte[] message) throws Exception {
            SecureRandom random = SecureRandom.getInstanceStrong();

            byte[] salt = new byte[SALT_LENGTH];
            random.nextBytes(salt);

            byte[] iv = new byte[IV_LENGTH];
            random.nextBytes(iv);

            SecretKeyFactory keyFactory = SecretKeyFactory.getInstance(KDF_ALGORITHM, getProviderName());
            PBEKeySpec keySpec = new PBEKeySpec(getPassword().toCharArray(), salt, ITERATION_COUNT, KEY_LENGTH);
            SecretKey secretKey = keyFactory.generateSecret(keySpec);
            SecretKeySpec aesKey = new SecretKeySpec(secretKey.getEncoded(), "AES");

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM, getProviderName());
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));

            byte[] cipherText = cipher.doFinal(message);

            byte[] combined = new byte[salt.length + iv.length + cipherText.length];
            System.arraycopy(salt, 0, combined, 0, salt.length);
            System.arraycopy(iv, 0, combined, salt.length, iv.length);
            System.arraycopy(cipherText, 0, combined, salt.length + iv.length, cipherText.length);

            return combined;
        }

        @Override
        protected byte[] decryptInternal(byte[] encrypted) throws Exception {
            byte[] salt = new byte[SALT_LENGTH];
            byte[] iv = new byte[IV_LENGTH];
            byte[] cipherText = new byte[encrypted.length - SALT_LENGTH - IV_LENGTH];

            System.arraycopy(encrypted, 0, salt, 0, SALT_LENGTH);
            System.arraycopy(encrypted, SALT_LENGTH, iv, 0, IV_LENGTH);
            System.arraycopy(encrypted, SALT_LENGTH + IV_LENGTH, cipherText, 0, cipherText.length);

            SecretKeyFactory keyFactory = SecretKeyFactory.getInstance(KDF_ALGORITHM, getProviderName());
            PBEKeySpec keySpec = new PBEKeySpec(getPassword().toCharArray(), salt, ITERATION_COUNT, KEY_LENGTH);
            SecretKey secretKey = keyFactory.generateSecret(keySpec);
            SecretKeySpec aesKey = new SecretKeySpec(secretKey.getEncoded(), "AES");

            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM, getProviderName());
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));

            return cipher.doFinal(cipherText);
        }
    }
}
