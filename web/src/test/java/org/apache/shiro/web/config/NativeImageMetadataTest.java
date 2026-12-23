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

import org.apache.shiro.web.filter.mgt.DefaultFilter;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that GraalVM native-image reflection metadata bundled in {@code shiro-web}
 * references valid classes and covers all {@link DefaultFilter} implementations.
 */
class NativeImageMetadataTest {

    private static final String REFLECT_CONFIG_PATH =
            "META-INF/native-image/org.apache.shiro/shiro-web/reflect-config.json";

    private static final Pattern NAME_PATTERN = Pattern.compile("\"name\"\\s*:\\s*\"([^\"]+)\"");

    @Test
    void reflectConfigEntriesExistAndCoverAllDefaultFilters() throws IOException, ClassNotFoundException {
        Set<String> registeredClasses = loadRegisteredClasses(REFLECT_CONFIG_PATH);
        assertThat(registeredClasses).isNotEmpty();

        for (String className : registeredClasses) {
            Class<?> clazz = Class.forName(className, false, getClass().getClassLoader());
            assertThat(clazz).isNotNull();
        }

        for (DefaultFilter defaultFilter : DefaultFilter.values()) {
            assertThat(registeredClasses)
                    .as("DefaultFilter.%s (%s) must be registered in %s",
                            defaultFilter.name(), defaultFilter.getFilterClass().getName(), REFLECT_CONFIG_PATH)
                    .contains(defaultFilter.getFilterClass().getName());
        }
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
