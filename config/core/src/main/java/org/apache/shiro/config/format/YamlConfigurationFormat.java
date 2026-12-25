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
package org.apache.shiro.config.format;

import org.apache.shiro.config.ConfigurationException;
import org.apache.shiro.config.ConfigurationFormat;
import org.apache.shiro.lang.util.ClassUtils;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;

import java.io.Reader;
import java.util.Map;
import java.util.Set;

/**
 * Reads Shiro configuration written in YAML. Needs the optional SnakeYAML Engine library.
 * <p/>
 * Only the standard YAML types are read, so a configuration file cannot create arbitrary objects.
 *
 * @since 3.1
 */
public class YamlConfigurationFormat implements ConfigurationFormat {

    @Override
    public Set<String> extensions() {
        return Set.of("yaml", "yml");
    }

    @Override
    public Map<?, ?> parse(Reader reader) {
        return Parser.parse(reader);
    }

    @Override
    public String requiredLibrary() {
        return "org.snakeyaml:snakeyaml-engine";
    }

    @Override
    public boolean available() {
        return ClassUtils.isAvailable("org.snakeyaml.engine.v2.api.Load");
    }

    // keeps SnakeYAML types out of the outer class, which must load when the library is absent
    private interface Parser {
        static Map<?, ?> parse(Reader reader) {
            Object root;
            try {
                root = new Load(LoadSettings.builder().build()).loadFromReader(reader);
            } catch (RuntimeException e) {
                throw new ConfigurationException("Unable to parse YAML configuration.", e);
            }
            if (root == null) {
                return Map.of();
            }
            if (root instanceof Map<?, ?> map) {
                return map;
            }
            throw new ConfigurationException("YAML configuration must be a map of sections.");
        }
    }
}
