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

import org.junit.jupiter.api.Test;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Collection;
import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;

/**
 * Test cases for the {@link AuthorizationFilter} class.
 *
 * @since 2.0
 */
public class IpFilterTest {

    @Test
    void accessShouldBeDeniedByDefault() throws Exception {
        IpFilter filter = new IpFilter();
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getRemoteAddr()).andReturn("192.168.42.42");
        replay(request);
        assertThat(filter.isAccessAllowed(request, null, null)).isFalse();
        verify(request);
    }

    @Test
    void accessShouldBeDeniedWhenNotInTheAllowedSet() throws Exception {
        IpFilter filter = new IpFilter();
        filter.setAuthorizedIps("192.168.33/24");
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getRemoteAddr()).andReturn("192.168.42.42");
        replay(request);
        assertThat(filter.isAccessAllowed(request, null, null)).isFalse();
        verify(request);
    }

    @Test
    void accessShouldBeGrantedToIpsInTheAllowedSet() throws Exception {
        IpFilter filter = new IpFilter();
        filter.setAuthorizedIps("192.168.32/24 192.168.33/24 192.168.34/24");
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getRemoteAddr()).andReturn("192.168.33.44");
        replay(request);
        assertThat(filter.isAccessAllowed(request, null, null)).isFalse();
        verify(request);
    }

    @Test
    void deniedTakesPrecedenceOverAllowed() throws Exception {
        IpFilter filter = new IpFilter();
        filter.setAuthorizedIps("192.168.0.0/16");
        filter.setDeniedIps("192.168.33.0/24");
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getRemoteAddr()).andReturn("192.168.33.44");
        replay(request);
        assertThat(filter.isAccessAllowed(request, null, null)).isFalse();
        verify(request);
    }

    @Test
    void willBlockAndAllowBasedOnIpSource() throws Exception {
        IpSource source = new IpSource() {
            @Override
            public Collection<String> getAuthorizedIps() {
                return Collections.singleton("192.168.0.0/16");
            }

            @Override
            public Collection<String> getDeniedIps() {
                return Collections.singleton("192.168.33.0/24");
            }
        };
        IpFilter filter = new IpFilter();
        filter.setIpSource(source);
        HttpServletRequest request = createNiceMock(HttpServletRequest.class);
        expect(request.getRemoteAddr()).andReturn("192.168.33.44");
        replay(request);
        assertThat(filter.isAccessAllowed(request, null, null)).isFalse();
        verify(request);
    }

    @Test
    void nullOrBlankRemoteAddressIsDeniedEvenWhenLoopbackIsAuthorized() throws Exception {
        IpFilter filter = new IpFilter();
        filter.setAuthorizedIps("127.0.0.1");

        HttpServletRequest nullRequest = createNiceMock(HttpServletRequest.class);
        expect(nullRequest.getRemoteAddr()).andReturn(null);
        replay(nullRequest);
        assertThat(filter.isAccessAllowed(nullRequest, null, null)).isFalse();
        verify(nullRequest);

        HttpServletRequest emptyRequest = createNiceMock(HttpServletRequest.class);
        expect(emptyRequest.getRemoteAddr()).andReturn("");
        replay(emptyRequest);
        assertThat(filter.isAccessAllowed(emptyRequest, null, null)).isFalse();
        verify(emptyRequest);

        HttpServletRequest blankRequest = createNiceMock(HttpServletRequest.class);
        expect(blankRequest.getRemoteAddr()).andReturn("   ");
        replay(blankRequest);
        assertThat(filter.isAccessAllowed(blankRequest, null, null)).isFalse();
        verify(blankRequest);
    }

    @Test
    void clearingAuthorizedAndDeniedIpsResetsMatchers() throws Exception {
        IpFilter filter = new IpFilter();
        filter.setAuthorizedIps("192.168.1.0/24");

        HttpServletRequest allowedReq = createNiceMock(HttpServletRequest.class);
        expect(allowedReq.getRemoteAddr()).andReturn("192.168.1.10");
        replay(allowedReq);
        assertThat(filter.isAccessAllowed(allowedReq, null, null)).isTrue();
        verify(allowedReq);

        filter.setAuthorizedIps("");
        HttpServletRequest afterClearAuth = createNiceMock(HttpServletRequest.class);
        expect(afterClearAuth.getRemoteAddr()).andReturn("192.168.1.10");
        replay(afterClearAuth);
        assertThat(filter.isAccessAllowed(afterClearAuth, null, null)).isFalse();
        verify(afterClearAuth);

        filter.setAuthorizedIps("192.168.1.0/24");
        filter.setDeniedIps("192.168.1.10");
        HttpServletRequest deniedReq = createNiceMock(HttpServletRequest.class);
        expect(deniedReq.getRemoteAddr()).andReturn("192.168.1.10");
        replay(deniedReq);
        assertThat(filter.isAccessAllowed(deniedReq, null, null)).isFalse();
        verify(deniedReq);

        filter.setDeniedIps(null);
        HttpServletRequest afterClearDenied = createNiceMock(HttpServletRequest.class);
        expect(afterClearDenied.getRemoteAddr()).andReturn("192.168.1.10");
        replay(afterClearDenied);
        assertThat(filter.isAccessAllowed(afterClearDenied, null, null)).isTrue();
        verify(afterClearDenied);
    }
}
