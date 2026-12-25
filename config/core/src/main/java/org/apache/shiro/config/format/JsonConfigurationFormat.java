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

import jakarta.json.Json;
import jakarta.json.JsonException;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.json.spi.JsonProvider;
import lombok.SneakyThrows;
import org.apache.shiro.config.ConfigurationException;
import org.apache.shiro.config.ConfigurationFormat;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads Shiro configuration written in strict JSON, from {@code .json} files.
 * Comments are an error here, see {@link WithComments} for files that have them.
 * <p/>
 * Needs a Jakarta JSON Processing implementation, which Jakarta EE servers provide and
 * Eclipse Parsson provides elsewhere. That API was chosen over Gson and Jackson because
 * Jakarta EE applications get it with nothing added and the server vendor keeps it patched.
 * The price is that it returns its own value types and has no comment support,
 * so the conversion to plain maps and the comment removal are done by hand.
 *
 * @since 3.1
 */
public class JsonConfigurationFormat implements ConfigurationFormat {
    @Override
    public Set<String> extensions() {
        return Set.of("json");
    }

    @Override
    @SneakyThrows(IOException.class)
    public Map<?, ?> parse(Reader reader) {
        var text = new StringWriter();
        reader.transferTo(text);
        String json = toJson(text.toString());
        return json.isBlank() ? Map.of() : Parser.parse(json);
    }

    String toJson(String text) {
        return text;
    }

    @Override
    public String requiredLibrary() {
        return "org.eclipse.parsson:parsson";
    }

    @Override
    public boolean available() {
        return ParserLibrary.available("jakarta.json.Json") && Parser.providerAvailable();
    }

    /**
     * Reads Shiro configuration written in JSON with comments, from {@code .jsonc} files.
     * {@code //} and {@code /* *}{@code /} comments are removed and the rest is read as strict JSON.
     * Trailing commas are not allowed.
     */
    public static class WithComments extends JsonConfigurationFormat {
        // a string, kept as group 1 so comment markers inside it survive, or a line comment, or a block comment
        private static final Pattern STRINGS_AND_COMMENTS =
                Pattern.compile("(\"[^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+\")|//.*|/\\*[\\s\\S]*?\\*/");

        @Override
        public Set<String> extensions() {
            return Set.of("jsonc");
        }

        @Override
        String toJson(String text) {
            // the space keeps the tokens on either side of a comment apart
            return STRINGS_AND_COMMENTS.matcher(text).replaceAll("$1 ");
        }
    }

    // keeps Jakarta JSON types out of the outer class, which must load when the library is absent
    private interface Parser {
        // the API jar can be present with no implementation behind it
        static boolean providerAvailable() {
            try {
                JsonProvider.provider();
                return true;
            } catch (JsonException e) {
                return false;
            }
        }

        static Map<?, ?> parse(String text) {
            try (var json = Json.createParser(new StringReader(text))) {
                json.next();
                var root = (Map<?, ?>) toTree(json.getObject());
                // a JsonReader would silently ignore anything after the root object
                if (json.hasNext()) {
                    throw new JsonException("Unexpected text after the root object.");
                }
                return root;
            } catch (RuntimeException e) {
                throw new ConfigurationException("Unable to parse JSON configuration.", e);
            }
        }

        private static Object toTree(JsonValue value) {
            return switch (value.getValueType()) {
                case OBJECT -> {
                    var map = new LinkedHashMap<String, Object>();
                    value.asJsonObject().forEach((key, member) -> map.put(key, toTree(member)));
                    yield map;
                }
                case ARRAY -> value.asJsonArray().stream().map(Parser::toTree).toList();
                case STRING -> ((JsonString) value).getString();
                case NULL -> null;
                default -> value.toString();
            };
        }
    }
}
