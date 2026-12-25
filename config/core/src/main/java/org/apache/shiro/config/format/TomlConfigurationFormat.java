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

import lombok.SneakyThrows;
import org.apache.shiro.config.ConfigurationException;
import org.apache.shiro.config.ConfigurationFormat;
import org.apache.shiro.lang.util.ClassUtils;
import org.tomlj.Toml;
import org.tomlj.TomlArray;
import org.tomlj.TomlTable;

import java.io.IOException;
import java.io.Reader;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Reads Shiro configuration written in TOML. Needs the optional tomlj library.
 *
 * @since 3.1
 */
public class TomlConfigurationFormat implements ConfigurationFormat {
    @Override
    public Set<String> extensions() {
        return Set.of("toml");
    }

    @Override
    public Map<?, ?> parse(Reader reader) {
        return Parser.parse(reader);
    }

    @Override
    public String requiredLibrary() {
        return "org.tomlj:tomlj";
    }

    @Override
    public boolean available() {
        return ClassUtils.isAvailable("org.tomlj.Toml");
    }

    // keeps tomlj types out of the outer class, which must load when the library is absent
    private interface Parser {
        @SneakyThrows(IOException.class)
        static Map<?, ?> parse(Reader reader) {
            var result = Toml.parse(reader);
            if (result.hasErrors()) {
                throw new ConfigurationException("Unable to parse TOML configuration: " + result.errors());
            }
            return toMap(result);
        }

        private static Map<String, Object> toMap(TomlTable table) {
            var map = new LinkedHashMap<String, Object>();
            table.toMap().forEach((key, value) -> map.put(key, toTree(value)));
            return map;
        }

        private static Object toTree(Object value) {
            if (value instanceof TomlTable table) {
                return toMap(table);
            }
            if (value instanceof TomlArray array) {
                return array.toList().stream().map(Parser::toTree).toList();
            }
            return value;
        }
    }
}
