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
package org.apache.shiro.web.util;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RedirectViewTest {

    @Test
    void appendQueryPropertiesWhenQuestionMarkOnlyInFragment() throws IOException {
        RedirectView view = new RedirectView("/dashboard#section?tab=1");
        StringBuilder targetUrl = new StringBuilder(view.getUrl());

        view.appendQueryProperties(targetUrl, Map.of("foo", "bar"), RedirectView.DEFAULT_ENCODING_SCHEME);

        assertThat(targetUrl.toString()).isEqualTo("/dashboard?foo=bar#section?tab=1");
    }

    @Test
    void appendMultipleQueryPropertiesWhenQuestionMarkOnlyInFragment() throws IOException {
        RedirectView view = new RedirectView("/dashboard#section?tab=1");
        StringBuilder targetUrl = new StringBuilder(view.getUrl());
        Map<String, String> params = new LinkedHashMap<>();
        params.put("foo", "bar");
        params.put("baz", "qux");

        view.appendQueryProperties(targetUrl, params, RedirectView.DEFAULT_ENCODING_SCHEME);

        assertThat(targetUrl.toString()).isEqualTo("/dashboard?foo=bar&baz=qux#section?tab=1");
    }

    @Test
    void appendQueryPropertiesWhenQueryAndFragmentWithQuestionMarkExist() throws IOException {
        RedirectView view = new RedirectView("/dashboard?existing=1#section?tab=1");
        StringBuilder targetUrl = new StringBuilder(view.getUrl());

        view.appendQueryProperties(targetUrl, Map.of("foo", "bar"), RedirectView.DEFAULT_ENCODING_SCHEME);

        assertThat(targetUrl.toString()).isEqualTo("/dashboard?existing=1&foo=bar#section?tab=1");
    }

    @Test
    void appendQueryPropertiesWithPlainFragment() throws IOException {
        RedirectView view = new RedirectView("/dashboard#section");
        StringBuilder targetUrl = new StringBuilder(view.getUrl());

        view.appendQueryProperties(targetUrl, Map.of("foo", "bar"), RedirectView.DEFAULT_ENCODING_SCHEME);

        assertThat(targetUrl.toString()).isEqualTo("/dashboard?foo=bar#section");
    }

    @Test
    void renderMergedOutputModelWithQuestionMarkInFragment() throws IOException {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        when(response.encodeRedirectURL(anyString())).thenAnswer(invocation -> invocation.getArgument(0));

        RedirectView view = new RedirectView("/dashboard#section?tab=1");
        view.renderMergedOutputModel(Map.of("foo", "bar"), request, response);

        verify(response).sendRedirect("/dashboard?foo=bar#section?tab=1");
    }
}
