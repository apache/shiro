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

import java.io.Reader;
import java.util.Map;
import java.util.Set;

/**
 * A configuration file format other than INI, such as YAML, TOML or JSON.
 * <p/>
 * Implementations only parse text into a plain tree. {@link ConfigurationFormats} converts that tree
 * into an {@link Ini}, so the mapping rules are the same for every format.
 * <p/>
 * Implementations are discovered with {@link java.util.ServiceLoader}.
 *
 * @see ConfigurationFormats
 * @since 3.1
 */
public interface ConfigurationFormat {
    /**
     * Returns the lower case file extensions handled by this format, without the leading dot.
     *
     * @return the file extensions handled by this format, for example {@code yaml} and {@code yml}.
     */
    Set<String> extensions();

    /**
     * Parses the configuration text into a tree made of {@link Map}s, {@link java.util.List}s and scalar values.
     * Keys are converted with {@link String#valueOf(Object)}, so they do not have to be strings.
     * Maps must keep the order of the keys in the text.
     *
     * @param reader the configuration text. The caller closes it.
     * @return the root of the parsed tree, never {@code null}. Empty text gives an empty map.
     * @throws ConfigurationException if the text cannot be parsed.
     */
    Map<?, ?> parse(Reader reader) throws ConfigurationException;

    /**
     * Returns the Maven coordinates of the parser library this format needs, or {@code null} if it needs none.
     * It is reported to the user when {@link #available()} is {@code false}.
     *
     * @return the {@code groupId:artifactId} of the required parser library, or {@code null}.
     */
    default String requiredLibrary() {
        return null;
    }

    /**
     * Returns {@code false} if this format cannot be used, usually because its optional parser library
     * is not on the classpath.
     *
     * @return {@code true} if this format can parse configuration.
     */
    default boolean available() {
        return true;
    }
}
