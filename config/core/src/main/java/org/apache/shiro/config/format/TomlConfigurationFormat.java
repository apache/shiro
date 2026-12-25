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
import org.tomlj.Toml;
import org.tomlj.TomlArray;
import org.tomlj.TomlTable;

import java.io.IOException;
import java.io.Reader;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads Shiro configuration written in TOML. Needs the optional tomlj library.
 * <p/>
 * Dotted keys keep the order they are written in, as in {@code shiro.ini}. That lets {@code [main]} declare an object
 * between two settings of another one, and lets other sections use dotted keys such as {@code john.doe}.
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
        return ParserLibrary.available("org.tomlj.Toml");
    }

    // keeps tomlj types out of the outer class, which must load when the library is absent
    private interface Parser {
        @SneakyThrows(IOException.class)
        static Map<?, ?> parse(Reader reader) {
            var result = Toml.parse(reader);
            if (result.hasErrors()) {
                throw new ConfigurationException("Unable to parse TOML configuration: " + result.errors());
            }
            var sections = new LinkedHashMap<String, Object>();
            result.toMap().forEach((name, value) -> sections.put(name, toTree(value)));
            return sections;
        }

        // tomlj groups dotted keys by table, which would move a $reference in [main] ahead of its declaration.
        // So a table becomes a flat map of dotted keys in the order they are written.
        private static Map<String, Object> toMap(TomlTable table) {
            var map = new LinkedHashMap<String, Object>();
            table.keyPathSet().stream()
                    .sorted(Comparator.<List<String>>comparingInt(path -> table.inputPositionOf(path).line())
                            .thenComparingInt(path -> table.inputPositionOf(path).column()))
                    .forEach(path -> map.put(String.join(".", path), toTree(table.get(path))));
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
