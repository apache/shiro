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

import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.authz.UnauthenticatedException;
import org.apache.shiro.authz.UnauthorizedException;
import org.apache.shiro.env.BasicIniEnvironment;
import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.subject.Subject;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatExceptionOfType;

/**
 * Verifies AspectJ enforcement of JSR-250 ({@code @RolesAllowed}, {@code @PermitAll}, {@code @DenyAll}) annotations.
 */
class Jsr250ServiceTest {

    private static SecurityManager securityManager;
    private static Jsr250DummyService service;
    private static Jsr250DummyService.ClassRestrictedJsr250Service classRestrictedService;

    @BeforeAll
    static void setUpClass() {
        securityManager = new BasicIniEnvironment("classpath:shiroDummyServiceTest.ini").getSecurityManager();
        service = new Jsr250DummyService();
        classRestrictedService = new Jsr250DummyService.ClassRestrictedJsr250Service();
    }

    private Runnable asAnonymous(Runnable action) {
        return new Subject.Builder(securityManager).buildSubject().associateWith(action);
    }

    private Runnable asUser(String username, String password, Runnable action) {
        Subject subject = new Subject.Builder(securityManager).buildSubject();
        subject.login(new UsernamePasswordToken(username, password));
        return subject.associateWith(action);
    }

    @Test
    void rolesAllowedEnforcesRoles() {
        assertThatExceptionOfType(UnauthenticatedException.class)
                .isThrownBy(() -> asAnonymous(() -> service.adminOnly()).run());
        assertThatExceptionOfType(UnauthorizedException.class)
                .isThrownBy(() -> asUser("joe", "bob", () -> service.adminOnly()).run());
        assertThatNoException()
                .isThrownBy(() -> asUser("root", "secret", () -> service.adminOnly()).run());

        assertThatExceptionOfType(UnauthenticatedException.class)
                .isThrownBy(() -> asAnonymous(() -> service.adminOrUser()).run());
        assertThatNoException()
                .isThrownBy(() -> asUser("joe", "bob", () -> service.adminOrUser()).run());
        assertThatNoException()
                .isThrownBy(() -> asUser("root", "secret", () -> service.adminOrUser()).run());
    }

    @Test
    void permitAllAllowsAnonymousAndAuthenticated() {
        assertThatNoException().isThrownBy(() -> asAnonymous(() -> service.permitAll()).run());
        assertThatNoException().isThrownBy(() -> asUser("joe", "bob", () -> service.permitAll()).run());
    }

    @Test
    void denyAllRejectsAnonymousAndAdmin() {
        assertThatExceptionOfType(UnauthenticatedException.class)
                .isThrownBy(() -> asAnonymous(() -> service.denyAll()).run());
        assertThatExceptionOfType(UnauthenticatedException.class)
                .isThrownBy(() -> asUser("root", "secret", () -> service.denyAll()).run());
    }

    @Test
    void classLevelRolesAllowedEnforced() {
        assertThatExceptionOfType(UnauthenticatedException.class)
                .isThrownBy(() -> asAnonymous(() -> classRestrictedService.invoke()).run());
        assertThatExceptionOfType(UnauthorizedException.class)
                .isThrownBy(() -> asUser("joe", "bob", () -> classRestrictedService.invoke()).run());
        assertThatNoException()
                .isThrownBy(() -> asUser("root", "secret", () -> classRestrictedService.invoke()).run());
    }
}
