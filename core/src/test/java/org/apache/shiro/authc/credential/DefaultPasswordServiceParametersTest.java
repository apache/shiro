/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.shiro.authc.credential;

import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.crypto.hash.DefaultHashService;
import org.apache.shiro.crypto.hash.Hash;
import org.apache.shiro.crypto.hash.HashRequest;
import org.apache.shiro.crypto.hash.SimpleHashProvider;
import org.apache.shiro.crypto.hash.format.Shiro1CryptFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that {@link DefaultPasswordService} hashes new passwords with the parameters configured in its hash service.
 */
class DefaultPasswordServiceParametersTest {

    private static final String PASSWORD = "secret#shiro,password;Jo8opech";

    private static final int ITERATIONS = 1234;

    private static final int MEMORY_KIB = 1024;

    @Test
    void argon2UsesConfiguredParameters() {
        var service = passwordService("argon2id", Map.of(
                "Argon2.iterations", "3", "Argon2.memoryKib", "1024", "Argon2.parallelism", "2"));

        String saved = service.encryptPassword(PASSWORD);

        assertThat(saved).startsWith("$shiro2$argon2id$v=19$t=3,m=1024,p=2$");
        assertThat(service.passwordsMatch(PASSWORD, saved)).isTrue();
        assertThat(service.passwordsMatch("wrong", saved)).isFalse();
    }

    @Test
    void argon2AcceptsNumbers() {
        var service = passwordService("argon2id", Map.of("Argon2.iterations", 2, "Argon2.memoryKib", MEMORY_KIB));

        assertThat(service.encryptPassword(PASSWORD)).startsWith("$shiro2$argon2id$v=19$t=2,m=1024,p=4$");
    }

    @Test
    void argon2KeepsDefaultsWithoutParameters() {
        assertThat(new DefaultPasswordService().encryptPassword(PASSWORD))
                .startsWith("$shiro2$argon2id$v=19$t=1,m=65536,p=4$");
    }

    @ParameterizedTest
    @ValueSource(strings = {"5", " 5 "})
    void bcryptUsesConfiguredCost(String cost) {
        assertBcryptCostFive(cost);
    }

    @Test
    void bcryptAcceptsNumbers() {
        assertBcryptCostFive(5);
    }

    private static void assertBcryptCostFive(Object cost) {
        var service = passwordService("2y", Map.of("BCrypt.cost", cost));

        String saved = service.encryptPassword(PASSWORD);

        assertThat(saved).startsWith("$shiro2$2y$5$");
        assertThat(service.passwordsMatch(PASSWORD, saved)).isTrue();
    }

    @Test
    void simpleHashUsesConfiguredIterations() {
        for (Object iterations : new Object[] {ITERATIONS, String.valueOf(ITERATIONS)}) {
            var service = passwordService("SHA-256", Map.of("SimpleHash.iterations", iterations));

            Hash hash = service.hashPassword(PASSWORD);

            assertThat(hash.getIterations()).isEqualTo(ITERATIONS);
            assertThat(service.passwordsMatch(PASSWORD, hash)).isTrue();
        }
    }

    @Test
    void invalidValuesFallBackToTheDefaults() {
        var argon2 = passwordService("argon2id", Map.of("Argon2.iterations", "many", "Argon2.memoryKib", "1024"));
        var sha256 = passwordService("SHA-256", Map.of("SimpleHash.iterations", "many"));

        assertThat(argon2.encryptPassword(PASSWORD)).startsWith("$shiro2$argon2id$v=19$t=1,m=1024,p=4$");
        assertThat(sha256.hashPassword(PASSWORD).getIterations())
                .isEqualTo(SimpleHashProvider.Parameters.DEFAULT_ITERATIONS);
    }

    @Test
    void everyPasswordGetsItsOwnSalt() {
        String fixedSalt = base64("0123456789abcdef");
        var argon2 = passwordService("argon2id", Map.of("Argon2.salt", fixedSalt, "Argon2.memoryKib", "1024"));
        var bcrypt = passwordService("2y", Map.of("BCrypt.salt", fixedSalt, "BCrypt.cost", "4"));

        assertThat(argon2.encryptPassword(PASSWORD)).isNotEqualTo(argon2.encryptPassword(PASSWORD));
        assertThat(bcrypt.encryptPassword(PASSWORD)).isNotEqualTo(bcrypt.encryptPassword(PASSWORD));
    }

    @Test
    void newHashesMatchWithASecretSalt() {
        // the hash itself checks the password and does not know the secret salt, so new hashes do not use it
        var service = passwordService("SHA-256", Map.of(
                "SimpleHash.secretSalt", base64("pepper"), "SimpleHash.iterations", ITERATIONS));
        var matcher = new PasswordMatcher();
        matcher.setPasswordService(service);

        Hash hash = service.hashPassword(PASSWORD);
        var info = new SimpleAuthenticationInfo("user", hash, "realm");

        assertThat(hash.getIterations()).isEqualTo(ITERATIONS);
        assertThat(service.passwordsMatch(PASSWORD, hash)).isTrue();
        assertThat(matcher.doCredentialsMatch(new UsernamePasswordToken("user", PASSWORD), info)).isTrue();
        assertThat(matcher.doCredentialsMatch(new UsernamePasswordToken("user", "wrong"), info)).isFalse();
    }

    @Test
    void existingShiro1HashesMatchWithTheSecretSalt() {
        var service = passwordService("SHA-256", Map.of("SimpleHash.secretSalt", base64("pepper")));
        service.setHashFormat(new Shiro1CryptFormat());
        Hash existing = service.getHashService().computeHash(new HashRequest.Builder().setSource(PASSWORD)
                .setAlgorithmName("SHA-256")
                .addParameter("SimpleHash.secretSalt", base64("pepper"))
                .addParameter("SimpleHash.iterations", ITERATIONS)
                .build());

        String saved = new Shiro1CryptFormat().format(existing);

        assertThat(saved).startsWith("$shiro1$SHA-256$" + ITERATIONS + "$");
        assertThat(service.passwordsMatch(PASSWORD, saved)).isTrue();
        assertThat(service.passwordsMatch("wrong", saved)).isFalse();
    }

    @Test
    void parametersOfTheRequestTakePrecedence() {
        var hashService = passwordService("SHA-256", Map.of("SimpleHash.iterations", ITERATIONS)).getHashService();
        var request = new HashRequest.Builder().setSource(PASSWORD);

        assertThat(hashService.computeHash(request.build()).getIterations()).isEqualTo(ITERATIONS);
        request.addParameter("SimpleHash.iterations", ITERATIONS + 1);
        assertThat(hashService.computeHash(request.build()).getIterations()).isEqualTo(ITERATIONS + 1);
    }

    private static DefaultPasswordService passwordService(String algorithmName, Map<String, Object> parameters) {
        var hashService = new DefaultHashService();
        hashService.setDefaultAlgorithmName(algorithmName);
        hashService.setParameters(parameters);
        var passwordService = new DefaultPasswordService();
        passwordService.setHashService(hashService);
        return passwordService;
    }

    private static String base64(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
