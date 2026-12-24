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
package org.apache.shiro.web.config;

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
 * Verifies that every class name referenced in Shiro's GraalVM native-image
 * {@code reachability-metadata.json} files resolves on the classpath.
 */
class NativeImageMetadataTest {

    private static final Pattern TYPE_PATTERN = Pattern.compile("\"(?:type|typeReached)\"\\s*:\\s*\"([^\"]+)\"");

    private static final List<String> METADATA_PATHS = List.of(
            "META-INF/native-image/org.apache.shiro/shiro-web/reachability-metadata.json",
            "META-INF/native-image/org.apache.shiro/shiro-core/reachability-metadata.json",
            "META-INF/native-image/org.apache.shiro/shiro-config-ogdl/reachability-metadata.json",
            "META-INF/native-image/org.apache.shiro/shiro-cache/reachability-metadata.json",
            "META-INF/native-image/org.apache.shiro/shiro-event/reachability-metadata.json",
            "META-INF/native-image/org.apache.shiro/shiro-crypto-hash/reachability-metadata.json",
            "META-INF/native-image/org.apache.shiro/shiro-crypto-cipher/reachability-metadata.json"
    );

    private static final Set<String> PRIMITIVE_ARRAYS = Set.of(
            "boolean[]", "byte[]", "char[]", "double[]", "float[]", "int[]", "long[]", "short[]"
    );

    @Test
    void reachabilityMetadataTypesResolveOnClasspath() throws IOException, ClassNotFoundException {
        for (String path : METADATA_PATHS) {
            Set<String> types = loadReferencedTypes(path);
            assertThat(types)
                    .as("Metadata file %s must declare at least one type", path)
                    .isNotEmpty();

            for (String typeName : types) {
                if (PRIMITIVE_ARRAYS.contains(typeName)) {
                    continue;
                }
                String resolvedName = typeName.endsWith("[]")
                        ? typeName.substring(0, typeName.length() - 2)
                        : typeName;
                Class<?> clazz = Class.forName(resolvedName, false, getClass().getClassLoader());
                assertThat(clazz).isNotNull();
            }
        }
    }

    private Set<String> loadReferencedTypes(String resourcePath) throws IOException {
        try (InputStream is = getClass().getClassLoader().getResourceAsStream(resourcePath)) {
            assertThat(is).as("Resource %s must exist on classpath", resourcePath).isNotNull();
            String json = new String(is.readAllBytes(), StandardCharsets.UTF_8);
            Set<String> types = new HashSet<>();
            Matcher matcher = TYPE_PATTERN.matcher(json);
            while (matcher.find()) {
                types.add(matcher.group(1));
            }
            return types;
        }
    }
}
