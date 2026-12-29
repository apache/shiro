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
package org.apache.shiro.web.filter.mgt;

import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler.AuthorizationConfigPolicy;
import org.apache.shiro.config.ConfigurationException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests that a filter repeated in a chain with a different configuration is rejected, because only the last
 * configuration would be enforced.
 */
@ResourceLock("AuthorizationConfigPolicy.strictParsing")
class RepeatedFilterConfigTest {
    private final DefaultFilterChainManager manager = new DefaultFilterChainManager();
    private boolean strictParsing;

    @BeforeEach
    void enableStrictParsing() {
        strictParsing = AuthorizationConfigPolicy.isStrictParsing();
        AuthorizationConfigPolicy.setStrictParsing(true);
    }

    @AfterEach
    void restoreStrictParsing() {
        AuthorizationConfigPolicy.setStrictParsing(strictParsing);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "roles[admin], roles[auditor]",
            "authc, perms[user:read], perms[user:write]",
            "authcBasic, authcBasic[POST]"
    })
    void rejectsDifferentConfigs(String definition) {
        assertThatExceptionOfType(ConfigurationException.class)
                .isThrownBy(() -> manager.createChain("/admin/**", definition))
                .withMessageContaining("/admin/**");
        assertThat(manager.getChain("/admin/**")).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "roles[\"admin,auditor\"]",
            "authc, authc",
            "roles[admin], perms[user:read], roles[admin]"
    })
    void acceptsSingleOrEqualConfigs(String definition) {
        manager.createChain("/admin/**", definition);
        assertThat(manager.getChain("/admin/**")).isNotEmpty();
    }

    @Test
    void acceptsChainConfigOfGlobalFilter() {
        manager.setGlobalFilters(List.of("ssl"));
        manager.createChain("/admin/**", "ssl[8443]");
        assertThat(manager.getChain("/admin/**")).hasSize(2);
    }

    @Test
    void onlyWarnsWhenNotStrict() {
        AuthorizationConfigPolicy.setStrictParsing(false);
        manager.createChain("/admin/**", "roles[admin], roles[auditor]");
        assertThat(manager.getChain("/admin/**")).hasSize(2);
    }
}
