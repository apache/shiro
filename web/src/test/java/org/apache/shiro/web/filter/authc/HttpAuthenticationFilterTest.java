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
package org.apache.shiro.web.filter.authc;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.BearerToken;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.config.Ini;
import org.apache.shiro.lang.codec.Base64;
import org.apache.shiro.web.env.IniWebEnvironment;
import org.apache.shiro.web.filter.mgt.FilterChainResolver;
import org.apache.shiro.web.filter.mgt.PathMatchingFilterChainResolver;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class HttpAuthenticationFilterTest {

    @Test
    void basicSchemeSupportsAndCreatesToken() {
        BasicHttpAuthenticationScheme scheme = new BasicHttpAuthenticationScheme();
        assertTrue(scheme.supports("Basic dXNlcjpzZWNyZXQ="));
        assertTrue(scheme.supports("basic dXNlcjpzZWNyZXQ="));
        assertFalse(scheme.supports("BasicFoo dXNlcjpzZWNyZXQ="));
        assertFalse(scheme.supports("Bearer tok"));
        assertFalse(scheme.supports(null));

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getRemoteHost()).thenReturn("127.0.0.1");

        String encoded = Base64.encodeToString("alice:p@ss:word".getBytes(StandardCharsets.UTF_8));
        AuthenticationToken token = scheme.createToken("Basic " + encoded, request, response);
        UsernamePasswordToken upToken = assertInstanceOf(UsernamePasswordToken.class, token);
        assertEquals("alice", upToken.getUsername());
        assertArrayEquals("p@ss:word".toCharArray(), upToken.getPassword());
        assertEquals("127.0.0.1", upToken.getHost());

        assertEquals("BASIC realm=\"MyApp\"", scheme.getChallengeHeaderValue("MyApp"));
    }

    @Test
    void basicSchemeHandlesInvalidBase64Gracefully() {
        BasicHttpAuthenticationScheme scheme = new BasicHttpAuthenticationScheme();
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);

        AuthenticationToken token = scheme.createToken("Basic !!!not-base64!!!", request, response);
        UsernamePasswordToken upToken = assertInstanceOf(UsernamePasswordToken.class, token);
        assertEquals("", upToken.getUsername());
        assertArrayEquals(new char[0], upToken.getPassword());
    }

    @Test
    void bearerSchemeSupportsAndCreatesToken() {
        BearerHttpAuthenticationScheme scheme = new BearerHttpAuthenticationScheme();
        assertTrue(scheme.supports("Bearer my-jwt-token"));
        assertTrue(scheme.supports("bearer my-jwt-token"));
        assertFalse(scheme.supports("BearerToken my-jwt-token"));
        assertFalse(scheme.supports("Basic abc"));
        assertFalse(scheme.supports(null));

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getRemoteHost()).thenReturn("10.0.0.2");

        AuthenticationToken token = scheme.createToken("Bearer my-jwt-token", request, response);
        BearerToken bearerToken = assertInstanceOf(BearerToken.class, token);
        assertEquals("my-jwt-token", bearerToken.getToken());
        assertEquals("10.0.0.2", bearerToken.getHost());

        assertEquals("Bearer realm=\"MyApp\"", scheme.getChallengeHeaderValue("MyApp"));
    }

    @Test
    void multiSchemeFilterDispatchesTokensAndEmitsMultipleChallenges() {
        HttpAuthenticationFilter filter = new HttpAuthenticationFilter();
        filter.setApplicationName("MyApp");
        filter.setSchemes(List.of(
                new BasicHttpAuthenticationScheme(),
                new BearerHttpAuthenticationScheme()
        ));

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);

        String encoded = Base64.encodeToString("bob:secret".getBytes(StandardCharsets.UTF_8));
        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Basic " + encoded);
        assertTrue(filter.isLoginAttempt(request, response));
        UsernamePasswordToken upToken = assertInstanceOf(
                UsernamePasswordToken.class,
                filter.createToken(request, response)
        );
        assertEquals("bob", upToken.getUsername());

        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Bearer tok-123");
        assertTrue(filter.isLoginAttempt(request, response));
        BearerToken bearerToken = assertInstanceOf(
                BearerToken.class,
                filter.createToken(request, response)
        );
        assertEquals("tok-123", bearerToken.getToken());

        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Digest foo");
        assertFalse(filter.isLoginAttempt(request, response));

        assertFalse(filter.sendChallenge(request, response));
        verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        verify(response).addHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "BASIC realm=\"MyApp\"");
        verify(response).addHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "Bearer realm=\"MyApp\"");
    }

    @Test
    void iniConfigWiresMultipleSchemesIntoHttpAuthenticationFilter() {
        Ini ini = new Ini();
        ini.load("""
                [main]
                basic = org.apache.shiro.web.filter.authc.BasicHttpAuthenticationScheme
                bearer = org.apache.shiro.web.filter.authc.BearerHttpAuthenticationScheme

                authcHttp = org.apache.shiro.web.filter.authc.HttpAuthenticationFilter
                authcHttp.schemes = $basic, $bearer

                [urls]
                /api/** = authcHttp
                """);

        IniWebEnvironment env = new IniWebEnvironment();
        env.setIni(ini);
        env.init();
        FilterChainResolver resolver = env.getFilterChainResolver();

        PathMatchingFilterChainResolver pathResolver =
                assertInstanceOf(PathMatchingFilterChainResolver.class, resolver);
        var filter = pathResolver.getFilterChainManager().getFilters().get("authcHttp");
        HttpAuthenticationFilter httpFilter = assertInstanceOf(HttpAuthenticationFilter.class, filter);
        assertEquals(2, httpFilter.getSchemes().size());
        assertInstanceOf(BasicHttpAuthenticationScheme.class, httpFilter.getSchemes().get(0));
        assertInstanceOf(BearerHttpAuthenticationScheme.class, httpFilter.getSchemes().get(1));
    }

    @Test
    void directlyInstantiatedFilterDefaultsToBasicSchemeWhenNoSchemesConfigured() {
        HttpAuthenticationFilter filter = new HttpAuthenticationFilter();
        filter.setApplicationName("MyApp");

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Basic dXNlcjpwYXNz");

        assertEquals(HttpServletRequest.BASIC_AUTH, filter.getAuthcScheme());
        assertEquals(HttpServletRequest.BASIC_AUTH, filter.getAuthzScheme());
        assertTrue(filter.isLoginAttempt(request, response));

        assertFalse(filter.sendChallenge(request, response));
        verify(response).setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        verify(response).setHeader(HttpAuthenticationFilter.AUTHENTICATE_HEADER, "BASIC realm=\"MyApp\"");
    }

    @Test
    void subclassesConsultConfiguredSchemesDuringCreateToken() {
        BasicHttpAuthenticationFilter basicFilter = new BasicHttpAuthenticationFilter();
        basicFilter.setSchemes(List.of(
                new BasicHttpAuthenticationScheme(),
                new BearerHttpAuthenticationScheme()
        ));

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Bearer cross-token");

        BearerToken bearerToken = assertInstanceOf(
                BearerToken.class,
                basicFilter.createToken(request, response)
        );
        assertEquals("cross-token", bearerToken.getToken());

        BearerHttpAuthenticationFilter bearerFilter = new BearerHttpAuthenticationFilter();
        bearerFilter.setSchemes(List.of(
                new BasicHttpAuthenticationScheme(),
                new BearerHttpAuthenticationScheme()
        ));
        String encoded = Base64.encodeToString("carol:pw".getBytes(StandardCharsets.UTF_8));
        when(request.getHeader(HttpAuthenticationFilter.AUTHORIZATION_HEADER)).thenReturn("Basic " + encoded);

        UsernamePasswordToken upToken = assertInstanceOf(
                UsernamePasswordToken.class,
                bearerFilter.createToken(request, response)
        );
        assertEquals("carol", upToken.getUsername());
    }
}
