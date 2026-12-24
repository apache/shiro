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
package org.apache.shiro.config.ogdl;

import org.apache.commons.text.StringSubstitutor;
import org.apache.commons.text.lookup.StringLookup;
import org.apache.commons.text.lookup.StringLookupFactory;

import java.util.Objects;
import java.util.stream.Stream;

/**
 * Commons-Text interpolation wrapper. This implementation uses a {@link StringSubstitutor} with the following
 * lookups: <code>sys</code> (system properties), <code>env</code> (environment variables>, and <code>const</code> (constants).
 *
 * <table>
 *     <tr>
 *         <th>lookup</th>
 *         <th>example</th>
 *         <th>value</th>
 *     </tr>
 *     <tr>
 *         <td>sys</td>
 *         <td>${os.name}</td>
 *         <td>mac os x</td>
 *     </tr>
 *     <tr>
 *         <td>env</td>
 *         <td>${EDITOR} (resolved from environment variables)</td>
 *         <td>vi</td>
 *     </tr>
 *     <tr>
 *         <td>const</td>
 *         <td>${const:java.awt.event.KeyEvent.VK_ENTER}</td>
 *         <td>\n</td>
 *     </tr>
 * </table>
 *
 * @see StringSubstitutor
 * @since 1.4
 */
public class CommonsInterpolator implements Interpolator {
    private static final String CONST_PREFIX = "const:";

    private final StringSubstitutor substitutor;

    public CommonsInterpolator() {
        // only the lookups below are enabled, never use StringSubstitutor.createInterpolator() here
        substitutor = new StringSubstitutor(key -> Stream.<StringLookup>of(
                        name -> name.startsWith(CONST_PREFIX)
                                ? StringLookupFactory.INSTANCE.constantStringLookup()
                                .apply(name.substring(CONST_PREFIX.length())) : null,
                        StringLookupFactory.INSTANCE.systemPropertyStringLookup(),
                        StringLookupFactory.INSTANCE.environmentVariableStringLookup())
                .map(lookup -> lookup.apply(key)).filter(Objects::nonNull).findFirst().orElse(null));
        substitutor.setEnableSubstitutionInVariables(true);
    }

    @Override
    public String interpolate(String value) {
        return substitutor.replace(value);
    }
}
