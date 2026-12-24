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
package org.apache.shiro.web.filter.authz;

import org.easymock.Capture;
import org.easymock.IAnswer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.HashMap;
import java.util.Map;

import static org.apache.shiro.web.filter.authz.SslFilter.HSTS.DEFAULT_MAX_AGE;
import static org.apache.shiro.web.filter.authz.SslFilter.HSTS.HTTP_HEADER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.easymock.EasyMock.capture;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.expectLastCall;
import static org.easymock.EasyMock.newCapture;
import static org.easymock.EasyMock.replay;

public class SslFilterTest {

    private HttpServletRequest request;
    private HttpServletResponse response;
    private SslFilter sslFilter;

    @BeforeEach
    public void before() {
        request = createNiceMock(HttpServletRequest.class);
        response = createNiceMock(HttpServletResponse.class);
        sslFilter = new SslFilter();

        final Map<String, String> headers = new HashMap<String, String>();

        final Capture<String> capturedName = newCapture();
        final Capture<String> capturedValue = newCapture();

        // mock HttpServletResponse.getHeader
        expect(response.getHeader(capture(capturedName))).andAnswer(new IAnswer<String>() {
            @Override
            public String answer() throws Throwable {
                String name = capturedName.getValue();
                return headers.get(name);
            }

        });

        // mock HttpServletResponse.addHeader
        response.addHeader(capture(capturedName), capture(capturedValue));
        expectLastCall().andAnswer(new IAnswer<Void>() {
            @Override
            public Void answer() throws Throwable {
                String name = capturedName.getValue();
                String value = capturedValue.getValue();
                headers.put(name, value);
                return (null);
            }
        });

        expect(request.isSecure()).andReturn(true).anyTimes();
        replay(request);
        replay(response);
    }

    @Test
    void testDisabledByDefault() {
        sslFilter.postHandle(request, response);
        assertThat(response.getHeader(HTTP_HEADER)).isNull();
    }

    @Test
    void testDefaultValues() {
        sslFilter.getHsts().setEnabled(true);
        sslFilter.postHandle(request, response);
        assertThat(response.getHeader(HTTP_HEADER)).isEqualTo("max-age=" + DEFAULT_MAX_AGE);
    }

    @SuppressWarnings("checkstyle:MagicNumber")
    @Test
    void testSetProperties() {
        sslFilter.getHsts().setEnabled(true);
        sslFilter.getHsts().setMaxAge(7776000);
        sslFilter.getHsts().setIncludeSubDomains(true);
        sslFilter.postHandle(request, response);

        String expected = "max-age=" + 7776000 + "; includeSubDomains";

        assertThat(response.getHeader(HTTP_HEADER)).isEqualTo(expected);
    }

    @Test
    void testHstsNotSentOverInsecureRequest() {
        HttpServletRequest insecureRequest = createNiceMock(HttpServletRequest.class);
        expect(insecureRequest.isSecure()).andReturn(false).anyTimes();
        replay(insecureRequest);

        sslFilter.getHsts().setEnabled(true);
        sslFilter.postHandle(insecureRequest, response);

        assertThat(response.getHeader(HTTP_HEADER)).isNull();
    }

}
