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

package org.apache.shiro.spring.web.config;

import org.apache.shiro.spring.testconfig.EventBusTestConfiguration;
import org.apache.shiro.spring.testconfig.RealmTestConfiguration;
import org.apache.shiro.web.mgt.CookieRememberMeManager;
import org.apache.shiro.web.servlet.Cookie;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;

import static org.assertj.core.api.Assertions.assertThat;

@SpringJUnitConfig(classes = {EventBusTestConfiguration.class, RealmTestConfiguration.class, ShiroWebConfiguration.class})
class ShiroWebConfigurationRememberMeValidityTest {
    private static final int CUSTOM_VALIDITY_SECONDS = 3600;

    @Nested
    // An empty property value leaves this nullable setting unset.
    @TestPropertySource(properties = "shiro.rememberMeManager.validitySeconds=")
    class Unset {
        @Autowired
        ShiroWebConfiguration shiroWebConfiguration;

        @Test
        void shouldLeaveRememberMeValidityUnsetByDefault() {
            assertThat(shiroWebConfiguration.rememberMeValiditySeconds).isNull();
            CookieRememberMeManager manager =
                    (CookieRememberMeManager) shiroWebConfiguration.rememberMeManager();
            assertThat(manager.getRememberMeValiditySeconds()).isNull();
        }
    }

    @Nested
    @TestPropertySource(properties = "shiro.rememberMeManager.validitySeconds=3600")
    class Custom {
        @Autowired
        ShiroWebConfiguration shiroWebConfiguration;

        @Test
        void shouldApplyRememberMeValidityIndependentlyOfCookieMaxAge() {
            assertThat(shiroWebConfiguration.rememberMeValiditySeconds).isEqualTo(CUSTOM_VALIDITY_SECONDS);
            CookieRememberMeManager manager =
                    (CookieRememberMeManager) shiroWebConfiguration.rememberMeManager();
            assertThat(manager.getRememberMeValiditySeconds()).isEqualTo(CUSTOM_VALIDITY_SECONDS);
            assertThat(manager.getCookie().getMaxAge()).isEqualTo(Cookie.ONE_YEAR);
        }
    }
}
