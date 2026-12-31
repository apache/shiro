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
package org.apache.shiro.guice.web;

import com.google.inject.CreationException;
import com.google.inject.Guice;
import com.google.inject.Module;
import org.apache.shiro.authz.aop.AuthorizingAnnotationHandler.AuthorizationConfigPolicy;
import org.apache.shiro.guice.ShiroModuleTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;

import jakarta.servlet.Filter;
import jakarta.servlet.ServletContext;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.easymock.EasyMock.createNiceMock;

/**
 * Tests that a filter repeated in a chain with a different configuration is rejected, because only the last
 * configuration would be enforced.
 */
@ResourceLock("AuthorizationConfigPolicy.strictParsing")
class RepeatedFilterConfigTest {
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

    @Test
    void rejectsDifferentConfigs() {
        assertRejected(moduleWithRoles(List.of(), "admin", "auditor"), "/admin/**");
    }

    @Test
    void rejectsDifferentGlobalConfigs() {
        assertRejected(moduleWithRoles(List.of("admin", "auditor"), "admin"), "global filters");
    }

    private static void assertRejected(Module module, String chainName) {
        assertThatExceptionOfType(CreationException.class)
                .isThrownBy(() -> Guice.createInjector(module))
                .withMessageContaining("Filter chain '" + chainName + "'");
    }

    private static Module moduleWithRoles(List<String> globalRoles, String... pathRoles) {
        return new ShiroWebModule(createNiceMock(ServletContext.class)) {
            @Override
            public List<FilterConfig<? extends Filter>> globalFilters() {
                return globalRoles.stream().<FilterConfig<? extends Filter>>map(role -> filterConfig(ROLES, role)).toList();
            }

            @Override
            protected void configureShiroWeb() {
                bindRealm().toInstance(createNiceMock(ShiroModuleTest.MockRealm.class));
                addFilterChain("/admin/**", Stream.of(pathRoles).map(role -> filterConfig(ROLES, role))
                        .toArray(FilterConfig[]::new));
            }
        };
    }
}
