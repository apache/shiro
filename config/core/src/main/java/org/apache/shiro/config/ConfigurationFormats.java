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

import lombok.NonNull;
import org.apache.shiro.lang.io.ResourceUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Loads Shiro configuration from any installed {@link ConfigurationFormat} and converts it into an {@link Ini}.
 * <p/>
 * The format is chosen by file extension. A path with the {@code ini} extension, with no extension, or with
 * an extension that no installed format handles is read as INI.
 * <p/>
 * A parsed tree is converted with these rules:
 * <ul>
 * <li>The root is a map. Each key is a section name and each value is a map.</li>
 * <li>In the {@code main} section nested maps are flattened into dotted keys, so
 * {@code securityManager: {sessionManager: {globalSessionTimeout: 1000}}} becomes
 * {@code securityManager.sessionManager.globalSessionTimeout = 1000}. The {@code class} key names the type
 * of an object, so {@code myRealm: {class: com.foo.MyRealm}} becomes {@code myRealm.class = com.foo.MyRealm}.</li>
 * <li>In every other section keys are taken as they are and a nested map is an error.</li>
 * <li>A list becomes its elements joined with a comma.</li>
 * <li>Any other value becomes its string form, and a null value becomes {@code null}.</li>
 * <li>The order of keys is kept.</li>
 * </ul>
 *
 * @since 3.1
 */
public interface ConfigurationFormats {
    /**
     * Name of the section whose nested maps are flattened into dotted keys.
     */
    String MAIN_SECTION_NAME = "main";

    /**
     * File extension of the built-in INI format.
     */
    String INI_EXTENSION = "ini";

    /**
     * Returns the file extensions of all the available formats, starting with {@code ini}.
     *
     * @return the file extensions that can be loaded, without the leading dot.
     */
    static Set<String> extensions() {
        var installed = formats().filter(ConfigurationFormat::available).flatMap(format -> format.extensions().stream());
        return Stream.concat(Stream.of(INI_EXTENSION), installed).collect(Collectors.toCollection(LinkedHashSet::new));
    }

    /**
     * Returns the default locations to look for configuration in, given the default INI locations.
     * The INI locations come first, followed by the same locations with the extension of every other
     * available format, so {@code classpath:shiro.ini} is followed by {@code classpath:shiro.yaml} when
     * YAML is available.
     *
     * @param iniLocations resource paths that end with the {@code ini} extension.
     * @return the given locations followed by the equivalent locations for the other available formats.
     */
    static List<String> defaultLocations(List<String> iniLocations) {
        return extensions().stream().flatMap(extension -> iniLocations.stream()
                        .map(location -> location.substring(0, location.length() - INI_EXTENSION.length()) + extension))
                .toList();
    }

    /**
     * Loads the configuration in the given stream, using the format that matches the extension of the given path.
     * The stream is closed after loading.
     *
     * @param resourcePath the path the stream was opened from. Only its file extension is used.
     * @param is           the configuration text, UTF-8 encoded.
     * @return a new {@code Ini} with the loaded configuration.
     * @throws ConfigurationException if the configuration cannot be loaded.
     */
    static Ini load(String resourcePath, InputStream is) throws ConfigurationException {
        try (is) {
            var format = findFormat(extension(resourcePath));
            if (format.isEmpty()) {
                var ini = new Ini();
                ini.load(is);
                return ini;
            }
            return toIni(format.get().parse(new InputStreamReader(is, StandardCharsets.UTF_8)));
        } catch (IOException e) {
            throw new ConfigurationException(e);
        }
    }

    /**
     * Converts a tree parsed by a {@link ConfigurationFormat} into an {@code Ini}.
     *
     * @param tree the root of the parsed tree.
     * @return a new {@code Ini} with the sections and values of the tree.
     * @throws ConfigurationException if the tree does not follow the rules described in this class.
     */
    static Ini toIni(@NonNull Map<?, ?> tree) throws ConfigurationException {
        var ini = new Ini();
        tree.forEach((name, values) -> {
            String sectionName = String.valueOf(name);
            if (!(values instanceof Map<?, ?> map)) {
                throw new ConfigurationException("Section '" + sectionName + "' must be a map.");
            }
            addValues(ini.addSection(sectionName), "", map, MAIN_SECTION_NAME.equals(sectionName));
        });
        return ini;
    }

    private static void addValues(Ini.Section section, String prefix, Map<?, ?> values, boolean flatten) {
        values.forEach((name, value) -> {
            String key = prefix + name;
            if (flatten && value instanceof Map<?, ?> nested) {
                addValues(section, key + ".", nested, true);
            } else {
                section.put(key, toString(section, key, value));
            }
        });
    }

    private static String toString(Ini.Section section, String key, Object value) {
        if (value instanceof Map) {
            throw new ConfigurationException("Value of '" + key + "' in section '" + section.getName()
                    + "' cannot be a map.");
        }
        if (value instanceof Collection<?> elements) {
            return elements.stream().map(element -> toString(section, key, element)).collect(Collectors.joining(", "));
        }
        return String.valueOf(value);
    }

    private static Optional<ConfigurationFormat> findFormat(String extension) {
        var matching = formats().filter(format -> format.extensions().contains(extension)).toList();
        var available = matching.stream().filter(ConfigurationFormat::available).findFirst();
        if (available.isEmpty() && !matching.isEmpty()) {
            throw new ConfigurationException("Configuration files with the '" + extension + "' extension need the "
                    + matching.get(0).requiredLibrary() + " library, which is not on the classpath.");
        }
        return available;
    }

    private static Stream<ConfigurationFormat> formats() {
        return ServiceLoader.load(ConfigurationFormat.class).stream().map(ServiceLoader.Provider::get);
    }

    private static String extension(String resourcePath) {
        if (resourcePath.startsWith(ResourceUtils.URL_PREFIX)) {
            resourcePath = resourcePath.replaceFirst("[?#].*", "");
        }
        String fileName = resourcePath.substring(Math.max(resourcePath.lastIndexOf('/'), resourcePath.lastIndexOf(':')) + 1);
        int dot = fileName.lastIndexOf('.');
        return dot < 0 ? "" : fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }
}
