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
package org.apache.shiro.authc.credential;

import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class SimpleCredentialsMatcherTest {

    private final SimpleCredentialsMatcher matcher = new SimpleCredentialsMatcher();

    @Test
    void inputStreamAccountCredentialsMatchCorrectPassword() {
        assertThat(matchAgainstStream("secret")).isTrue();
    }

    @Test
    void inputStreamAccountCredentialsRejectEmptyPassword() {
        assertThat(matchAgainstStream("")).isFalse();
    }

    @Test
    void inputStreamAccountCredentialsRejectWrongPassword() {
        assertThat(matchAgainstStream("wrong")).isFalse();
    }

    @Test
    void emptyAccountCredentialsNeverMatch() {
        var info = new SimpleAuthenticationInfo("user", new byte[0], "realm");
        assertThat(matcher.doCredentialsMatch(new UsernamePasswordToken("user", ""), info)).isFalse();
    }

    @Test
    void nullAccountCredentialsNeverMatch() {
        var info = new SimpleAuthenticationInfo("user", null, "realm");
        assertThat(matcher.doCredentialsMatch(new UsernamePasswordToken("user", "secret"), info)).isFalse();
    }

    private boolean matchAgainstStream(String submitted) {
        var stored = new ByteArrayInputStream("secret".getBytes(StandardCharsets.UTF_8));
        var info = new SimpleAuthenticationInfo("user", stored, "realm");
        return matcher.doCredentialsMatch(new UsernamePasswordToken("user", submitted), info);
    }
}
