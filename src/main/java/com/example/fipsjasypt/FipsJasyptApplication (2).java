package com.example.fipsjasypt;

import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.jasypt.encryption.StringEncryptor;
import org.springframework.beans.factory.annotation.Autowired;

@SpringBootApplication
public class FipsJasyptApplication implements CommandLineRunner {

    @Autowired
    private StringEncryptor encryptor;

    public static void main(String[] args) {
        SpringApplication.run(FipsJasyptApplication.class, args);
    }

    @Override
    public void run(String... args) throws Exception {
        String plaintext = "HelloFIPS!";
        System.out.println("Plaintext: " + plaintext);

        String encrypted = encryptor.encrypt(plaintext);
        System.out.println("Encrypted: ENC(" + encrypted + ")");

        String decrypted = encryptor.decrypt(encrypted);
        System.out.println("Decrypted: " + decrypted);
    }
}
