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

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class RedirectViewTest {

    @ParameterizedTest
    @CsvSource({
        "/dashboard#section?tab=1, /dashboard?foo=bar#section?tab=1",
        "/dashboard?existing=1#section?tab=1, /dashboard?existing=1&foo=bar#section?tab=1"
    })
    void appendQueryPropertiesWithQuestionMarkInFragment(String url, String expected) throws IOException {
        RedirectView view = new RedirectView(url);
        StringBuilder targetUrl = new StringBuilder(view.getUrl());

        view.appendQueryProperties(targetUrl, Map.of("foo", "bar"), RedirectView.DEFAULT_ENCODING_SCHEME);

        assertThat(targetUrl.toString()).isEqualTo(expected);
    }
}
