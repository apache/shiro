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
package org.apache.shiro.aspectj;

import org.apache.shiro.SecurityUtils;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.authz.UnauthenticatedException;
import org.apache.shiro.authz.UnauthorizedException;
import org.apache.shiro.env.BasicIniEnvironment;
import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatExceptionOfType;

/**
 * Verifies AspectJ enforcement of JSR-250 ({@code @RolesAllowed}, {@code @PermitAll}, {@code @DenyAll}) annotations.
 */
class Jsr250ServiceTest {

    private static Jsr250DummyService service;
    private static Jsr250DummyService.ClassRestrictedJsr250Service classRestrictedService;

    private Subject subject;

    @BeforeAll
    static void setUpClass() {
        var basicIniEnvironment = new BasicIniEnvironment("classpath:shiroDummyServiceTest.ini");
        SecurityUtils.setSecurityManager(basicIniEnvironment.getSecurityManager());
        service = new Jsr250DummyService();
        classRestrictedService = new Jsr250DummyService.ClassRestrictedJsr250Service();
    }

    @AfterAll
    static void tearDownClass() {
        SecurityUtils.setSecurityManager(null);
    }

    @BeforeEach
    void setUp() {
        subject = SecurityUtils.getSubject();
    }

    @AfterEach
    void tearDown() {
        subject.logout();
    }

    private void loginAsUser() {
        subject.login(new UsernamePasswordToken("joe", "bob"));
    }

    private void loginAsAdmin() {
        subject.login(new UsernamePasswordToken("root", "secret"));
    }

    @Test
    void rolesAllowedAdminRejectsAnonymous() {
        assertThatExceptionOfType(UnauthenticatedException.class).isThrownBy(() -> service.adminOnly());
    }

    @Test
    void rolesAllowedAdminRejectsUser() {
        loginAsUser();
        assertThatExceptionOfType(UnauthorizedException.class).isThrownBy(() -> service.adminOnly());
    }

    @Test
    void rolesAllowedAdminAllowsAdmin() {
        loginAsAdmin();
        assertThatNoException().isThrownBy(() -> service.adminOnly());
    }

    @Test
    void rolesAllowedMultipleRejectsAnonymous() {
        assertThatExceptionOfType(UnauthenticatedException.class).isThrownBy(() -> service.adminOrUser());
    }

    @Test
    void rolesAllowedMultipleAllowsUserAndAdmin() {
        loginAsUser();
        assertThatNoException().isThrownBy(() -> service.adminOrUser());
        subject.logout();

        loginAsAdmin();
        assertThatNoException().isThrownBy(() -> service.adminOrUser());
    }

    @Test
    void permitAllAllowsAnonymousAndAuthenticated() {
        assertThatNoException().isThrownBy(() -> service.permitAll());

        loginAsUser();
        assertThatNoException().isThrownBy(() -> service.permitAll());
    }

    @Test
    void denyAllRejectsAnonymousAndAdmin() {
        assertThatExceptionOfType(UnauthenticatedException.class).isThrownBy(() -> service.denyAll());

        loginAsAdmin();
        assertThatExceptionOfType(UnauthenticatedException.class).isThrownBy(() -> service.denyAll());
    }

    @Test
    void classLevelRolesAllowedEnforced() {
        assertThatExceptionOfType(UnauthenticatedException.class).isThrownBy(() -> classRestrictedService.invoke());

        loginAsUser();
        assertThatExceptionOfType(UnauthorizedException.class).isThrownBy(() -> classRestrictedService.invoke());
        subject.logout();

        loginAsAdmin();
        assertThatNoException().isThrownBy(() -> classRestrictedService.invoke());
    }
}
