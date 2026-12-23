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
package org.apache.shiro.config;

import org.apache.shiro.crypto.hash.format.Base64Format;
import org.apache.shiro.crypto.hash.format.HexFormat;
import org.apache.shiro.crypto.hash.format.Shiro1CryptFormat;
import org.apache.shiro.crypto.hash.format.Shiro2CryptFormat;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that GraalVM native-image reflection metadata bundled in core Shiro modules
 * references valid classes on the classpath.
 */
class NativeImageMetadataTest {

    private static final Pattern NAME_PATTERN = Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"");

    private static final List<String> CORE_METADATA_PATHS = List.of(
            "META-INF/native-image/org.apache.shiro/shiro-core/reflect-config.json",
            "META-INF/native-image/org.apache.shiro/shiro-config-ogdl/reflect-config.json",
            "META-INF/native-image/org.apache.shiro/shiro-cache/reflect-config.json",
            "META-INF/native-image/org.apache.shiro/shiro-event/reflect-config.json",
            "META-INF/native-image/org.apache.shiro/shiro-crypto-hash/reflect-config.json",
            "META-INF/native-image/org.apache.shiro/shiro-crypto-cipher/reflect-config.json"
    );

    private static final Set<String> PRIMITIVE_ARRAYS = Set.of(
            "boolean[]", "byte[]", "char[]", "double[]", "float[]", "int[]", "long[]", "short[]"
    );

    @Test
    void reflectConfigEntriesResolveOnClasspath() throws IOException, ClassNotFoundException {
        for (String path : CORE_METADATA_PATHS) {
            Set<String> registeredClasses = loadRegisteredClasses(path);
            assertThat(registeredClasses)
                    .as("Metadata file %s must declare at least one class", path)
                    .isNotEmpty();

            for (String className : registeredClasses) {
                if (PRIMITIVE_ARRAYS.contains(className)) {
                    continue;
                }
                String resolvedName = className.endsWith("[]")
                        ? className.substring(0, className.length() - 2)
                        : className;
                Class<?> clazz = Class.forName(resolvedName, false, getClass().getClassLoader());
                assertThat(clazz).isNotNull();
            }
        }
    }

    @Test
    @SuppressWarnings("deprecation")
    void hashReflectConfigCoversProvidedHashFormats() throws IOException {
        String hashMetadataPath = "META-INF/native-image/org.apache.shiro/shiro-crypto-hash/reflect-config.json";
        Set<String> registeredClasses = loadRegisteredClasses(hashMetadataPath);

        assertThat(registeredClasses).contains(
                HexFormat.class.getName(),
                Base64Format.class.getName(),
                Shiro1CryptFormat.class.getName(),
                Shiro2CryptFormat.class.getName()
        );
    }

    private Set<String> loadRegisteredClasses(String resourcePath) throws IOException {
        try (InputStream is = getClass().getClassLoader().getResourceAsStream(resourcePath)) {
            assertThat(is).as("Resource %s must exist on classpath", resourcePath).isNotNull();
            String json = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            Set<String> classNames = new HashSet<>();
            Matcher matcher = NAME_PATTERN.matcher(json);
            while (matcher.find()) {
                classNames.add(matcher.group(1));
            }
            return classNames;
        }
    }
}
