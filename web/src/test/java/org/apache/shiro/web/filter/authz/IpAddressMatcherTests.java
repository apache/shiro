/*
 * Copyright 2002-2016 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.shiro.web.filter.authz;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @since 2.0
 */
public class IpAddressMatcherTests {
    final IpAddressMatcher v6matcher = new IpAddressMatcher("fe80::21f:5bff:fe33:bd68");
    final IpAddressMatcher v4matcher = new IpAddressMatcher("192.168.1.104");
    final String ipv6Address = "fe80::21f:5bff:fe33:bd68";
    final String ipv4Address = "192.168.1.104";

    @Test
    void ipv6MatcherMatchesIpv6Address() {
        assertThat(v6matcher.matches(ipv6Address)).isTrue();
    }

    @Test
    void ipv6MatcherDoesntMatchIpv4Address() {
        assertThat(v6matcher.matches(ipv4Address)).isFalse();
    }

    @Test
    void ipv4MatcherMatchesIpv4Address() {
        assertThat(v4matcher.matches(ipv4Address)).isTrue();
    }

    @Test
    void ipv4SubnetMatchesCorrectly() throws Exception {
        IpAddressMatcher matcher = new IpAddressMatcher("192.168.1.0/24");
        assertThat(matcher.matches(ipv4Address)).isTrue();
        matcher = new IpAddressMatcher("192.168.1.128/25");
        assertThat(matcher.matches(ipv4Address)).isFalse();
        assertThat(matcher.matches("192.168.1.159")).isTrue();
    }

    @Test
    void ipv6RangeMatches() throws Exception {
        IpAddressMatcher matcher = new IpAddressMatcher("2001:DB8::/48");
        assertThat(matcher.matches("2001:DB8:0:0:0:0:0:0")).isTrue();
        assertThat(matcher.matches("2001:DB8:0:0:0:0:0:1")).isTrue();
        assertThat(matcher.matches("2001:DB8:0:FFFF:FFFF:FFFF:FFFF:FFFF")).isTrue();
        assertThat(matcher.matches("2001:DB8:1:0:0:0:0:0")).isFalse();
    }

    // https://github.com/spring-projects/spring-security/issues/1970q
    @Test
    void zeroMaskMatchesAnything() throws Exception {
        IpAddressMatcher matcher = new IpAddressMatcher("0.0.0.0/0");

        assertThat(matcher.matches("123.4.5.6")).isTrue();
        assertThat(matcher.matches("192.168.0.159")).isTrue();

        matcher = new IpAddressMatcher("192.168.0.159/0");
        assertThat(matcher.matches("123.4.5.6")).isTrue();
        assertThat(matcher.matches("192.168.0.159")).isTrue();
    }

    @Test
    void maskLongerThanIpv4AddressIsRejected() {
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher("192.168.1.0/33"));
    }

    @Test
    void maskLongerThanIpv6AddressIsRejected() {
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher("2001:DB8::/129"));
    }

    @Test
    void negativeMaskIsRejected() {
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher("192.168.1.0/-1"));
    }

    @Test
    void fullLengthMasksMatchSingleAddress() {
        IpAddressMatcher matcher = new IpAddressMatcher("192.168.1.104/32");
        assertThat(matcher.matches(ipv4Address)).isTrue();
        assertThat(matcher.matches("192.168.1.105")).isFalse();
        matcher = new IpAddressMatcher("fe80::21f:5bff:fe33:bd68/128");
        assertThat(matcher.matches(ipv6Address)).isTrue();
        assertThat(matcher.matches("fe80::21f:5bff:fe33:bd69")).isFalse();
    }

    @Test
    void nullAndBlankConstructorArgumentsAreRejected() {
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher(null));
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher(""));
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher("   "));
        assertThatIllegalArgumentException().isThrownBy(() -> new IpAddressMatcher("/24"));
    }

    @Test
    void nullAndBlankAddressesDoNotMatchLoopbackOrWildcard() {
        IpAddressMatcher loopback = new IpAddressMatcher("127.0.0.1");
        assertThat(loopback.matches(null)).isFalse();
        assertThat(loopback.matches("")).isFalse();
        assertThat(loopback.matches("   ")).isFalse();

        IpAddressMatcher wildcard = new IpAddressMatcher("0.0.0.0/0");
        assertThat(wildcard.matches(null)).isFalse();
        assertThat(wildcard.matches("")).isFalse();
        assertThat(wildcard.matches("   ")).isFalse();
    }
}
