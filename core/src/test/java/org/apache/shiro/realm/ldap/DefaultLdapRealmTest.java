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
package org.apache.shiro.realm.ldap;

import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.IncorrectCredentialsException;
import org.apache.shiro.authc.SimpleAccount;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.authc.credential.SimpleCredentialsMatcher;
import org.apache.shiro.cache.MapCache;
import org.apache.shiro.crypto.hash.Hash;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.naming.NamingException;
import javax.naming.ldap.LdapContext;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.AssertionsForClassTypes.assertThatExceptionOfType;
import static org.easymock.EasyMock.createMock;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.eq;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.isA;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;

/**
 * Tests for the {@link DefaultLdapRealm} class.
 *
 * @since 1.3
 */
@SuppressWarnings({"ThrowableInstanceNeverThrown"})
public class DefaultLdapRealmTest {

    private DefaultLdapRealm realm;

    // this method can be collapsed back into setUp once the JndiLdapRealm has been removed in 2.0
    protected DefaultLdapRealm getNewRealmUnderTest() {
        return new DefaultLdapRealm();
    }

    @BeforeEach
    public void setUp() {
        realm = getNewRealmUnderTest();
    }

    @Test
    void testDefaultInstance() {
        assertThat(realm.getCredentialsMatcher() instanceof SimpleCredentialsMatcher).isTrue();
        assertThat(realm.getAuthenticationTokenClass()).isEqualTo(AuthenticationToken.class);
        assertThat(realm.getContextFactory() instanceof JndiLdapContextFactory).isTrue();
    }

    @Test
    void testSetUserDnTemplateNull() {
        assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> {
            realm.setUserDnTemplate(null);
        });
    }

    @Test
    void testSetUserDnTemplateEmpty() {
        assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> {
            realm.setUserDnTemplate("  ");
        });
    }

    @Test
    void testSetUserDnTemplateWithoutToken() {
        assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> {
            realm.setUserDnTemplate("uid=,ou=users,dc=mycompany,dc=com");
        });
    }

    @Test
    void testUserDnTemplate() {
        String template = "uid={0},ou=users,dc=mycompany,dc=com";
        realm.setUserDnTemplate(template);
        assertThat(realm.getUserDnTemplate()).isEqualTo(template);
    }

    @Test
    void testUserDnTemplateSubstitution() throws NamingException {
        realm.setUserDnTemplate("uid={0},ou=users,dc=mycompany,dc=com");
        LdapContextFactory factory = createMock(LdapContextFactory.class);
        realm.setContextFactory(factory);

        Object expectedPrincipal = "uid=jsmith,ou=users,dc=mycompany,dc=com";

        expect(factory.getLdapContext(eq(expectedPrincipal), isA(Object.class)))
                .andReturn(createNiceMock(LdapContext.class));
        replay(factory);

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        verify(factory);
    }

    @Test
    void testGetAuthenticationInfoNamingAuthenticationException() throws NamingException {
        assertThatExceptionOfType(AuthenticationException.class).isThrownBy(() -> {
            realm.setUserDnTemplate("uid={0},ou=users,dc=mycompany,dc=com");
            LdapContextFactory factory = createMock(LdapContextFactory.class);
            realm.setContextFactory(factory);

            expect(factory.getLdapContext(isA(Object.class), isA(Object.class)))
                    .andThrow(new javax.naming.AuthenticationException("LDAP Authentication failed."));
            replay(factory);

            realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        });
    }

    @Test
    void testGetAuthenticationInfoNamingException() throws NamingException {
        assertThatExceptionOfType(AuthenticationException.class).isThrownBy(() -> {
            realm.setUserDnTemplate("uid={0},ou=users,dc=mycompany,dc=com");
            LdapContextFactory factory = createMock(LdapContextFactory.class);
            realm.setContextFactory(factory);

            expect(factory.getLdapContext(isA(Object.class), isA(Object.class)))
                    .andThrow(new NamingException("Communication error."));
            replay(factory);

            realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        });
    }

    @Test
    void clearingTokenDoesNotAlterAuthenticationInfo() throws NamingException {
        realm.setUserDnTemplate("uid={0},ou=users,dc=mycompany,dc=com");
        LdapContextFactory factory = createNiceMock(LdapContextFactory.class);
        realm.setContextFactory(factory);
        expect(factory.getLdapContext(isA(Object.class), isA(Object.class)))
                .andReturn(createNiceMock(LdapContext.class));
        replay(factory);

        var token = new UsernamePasswordToken("jsmith", "secret");
        var info = realm.getAuthenticationInfo(token);
        token.clear();

        assertThat(info.getCredentials()).isEqualTo("secret".toCharArray());
    }

    @Test
    void cachedInfoHoldsSaltedHashInsteadOfPassword() throws NamingException {
        Map<Object, AuthenticationInfo> cache = enableAuthenticationCaching(realm);
        // one bind for each user, all other attempts are answered from the cache
        LdapContextFactory factory = expectBinds(realm, 2);

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        realm.getAuthenticationInfo(new UsernamePasswordToken("jdoe", "secret"));
        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));

        assertThat(cache).containsOnlyKeys("jsmith", "jdoe");
        assertThat(cache.get("jsmith").getCredentials()).isInstanceOf(Hash.class);
        Hash hash = (Hash) cache.get("jsmith").getCredentials();
        assertThat(hash.getSalt().getBytes()).isNotEmpty();
        assertThat(hash.getBytes()).isNotEqualTo("secret".getBytes(UTF_8));
        // same password, but another salt
        assertThat(cache.get("jdoe").getCredentials()).isInstanceOf(Hash.class).isNotEqualTo(hash);

        for (String wrongPassword : new String[] {"wrong", "", null, hash.toHex(), hash.toBase64()}) {
            assertThatExceptionOfType(IncorrectCredentialsException.class).isThrownBy(() ->
                    realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", wrongPassword)));
        }
        verify(factory);
    }

    @Test
    void hashIterationsAreConfigurable() throws NamingException {
        Map<Object, AuthenticationInfo> cache = enableAuthenticationCaching(realm);
        LdapContextFactory factory = expectBinds(realm, 2);
        var matcher = (LdapCredentialsMatcher) realm.getCredentialsMatcher();

        matcher.setHashIterations(5);
        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        matcher.setHashIterations(0);
        realm.getAuthenticationInfo(new UsernamePasswordToken("jdoe", "secret"));

        assertThat(((Hash) cache.get("jsmith").getCredentials()).getIterations()).isEqualTo(5);
        assertThat(((Hash) cache.get("jdoe").getCredentials()).getIterations()).isEqualTo(1);
        // the entry that was cached with another number of iterations still matches
        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        verify(factory);
    }

    @Test
    void cachedEntryCanBeSerialized() throws NamingException, IOException, ClassNotFoundException {
        Map<Object, AuthenticationInfo> cache = enableAuthenticationCaching(realm);
        LdapContextFactory factory = expectBinds(realm, 1);
        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));

        var bytes = new ByteArrayOutputStream();
        try (var output = new ObjectOutputStream(bytes)) {
            output.writeObject(cache.get("jsmith"));
        }
        try (var input = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            cache.put("jsmith", (AuthenticationInfo) input.readObject());
        }

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        assertThatExceptionOfType(IncorrectCredentialsException.class).isThrownBy(() ->
                realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "wrong")));
        verify(factory);
    }

    @Test
    void plaintextEntryThatIsAlreadyCachedStillMatches() throws NamingException {
        Map<Object, AuthenticationInfo> cache = enableAuthenticationCaching(realm);
        LdapContextFactory factory = expectBinds(realm, 0);
        cache.put("jsmith", new SimpleAuthenticationInfo("jsmith", "secret".toCharArray(), realm.getName()));

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        assertThatExceptionOfType(IncorrectCredentialsException.class).isThrownBy(() ->
                realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "wrong")));
        verify(factory);
    }

    @Test
    void customCredentialsMatcherReceivesUnchangedInfo() throws NamingException {
        realm.setCredentialsMatcher(new SimpleCredentialsMatcher());
        Map<Object, AuthenticationInfo> cache = enableAuthenticationCaching(realm);
        expectBinds(realm, 1);

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));

        assertThat(cache.get("jsmith").getCredentials()).isEqualTo("secret".toCharArray());
    }

    @Test
    void overriddenCreateAuthenticationInfoKeepsItsType() throws NamingException {
        realm = new DefaultLdapRealm() {
            @Override
            protected AuthenticationInfo createAuthenticationInfo(AuthenticationToken token, Object ldapPrincipal,
                                                                  Object ldapCredentials, LdapContext ldapContext) {
                return new SimpleAccount(token.getPrincipal(), ldapCredentials, getName());
            }
        };
        Map<Object, AuthenticationInfo> cache = enableAuthenticationCaching(realm);
        expectBinds(realm, 1);

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));

        assertThat(cache.get("jsmith")).isInstanceOf(SimpleAccount.class);
        assertThat(cache.get("jsmith").getCredentials()).isInstanceOf(Hash.class);
    }

    @Test
    void passwordReturnedAsStreamIsReadOnlyOnce() throws NamingException {
        realm = new DefaultLdapRealm() {
            @Override
            protected AuthenticationInfo createAuthenticationInfo(AuthenticationToken token, Object ldapPrincipal,
                                                                  Object ldapCredentials, LdapContext ldapContext) {
                var password = new ByteArrayInputStream("secret".getBytes(UTF_8));
                return new SimpleAuthenticationInfo(token.getPrincipal(), password, getName());
            }
        };
        enableAuthenticationCaching(realm);
        LdapContextFactory factory = expectBinds(realm, 1);

        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));
        realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", "secret"));

        for (String wrongPassword : new String[] {"wrong", "", null}) {
            assertThatExceptionOfType(IncorrectCredentialsException.class).isThrownBy(() ->
                    realm.getAuthenticationInfo(new UsernamePasswordToken("jsmith", wrongPassword)));
        }
        verify(factory);
    }

    private static Map<Object, AuthenticationInfo> enableAuthenticationCaching(DefaultLdapRealm realm) {
        Map<Object, AuthenticationInfo> cache = new HashMap<>();
        realm.setAuthenticationCachingEnabled(true);
        realm.setAuthenticationCache(new MapCache<>("test", cache));
        return cache;
    }

    private static LdapContextFactory expectBinds(DefaultLdapRealm realm, int count) throws NamingException {
        LdapContextFactory factory = createMock(LdapContextFactory.class);
        if (count > 0) {
            expect(factory.getLdapContext(isA(Object.class), isA(Object.class)))
                    .andReturn(createNiceMock(LdapContext.class)).times(count);
        }
        replay(factory);
        realm.setContextFactory(factory);
        return factory;
    }

    /**
     * This test simulates that if a non-String principal (i.e. not a username) is passed as the LDAP principal, that
     * it is not altered into a User DN and is passed as-is.  This will allow principals to be things like X.509
     * certificates as well instead of only strings.
     *
     * @throws NamingException not thrown
     */
    @Test
    void testGetAuthenticationInfoNonSimpleToken() throws NamingException {
        realm.setUserDnTemplate("uid={0},ou=users,dc=mycompany,dc=com");
        LdapContextFactory factory = createMock(LdapContextFactory.class);
        realm.setContextFactory(factory);

        final UUID userId = UUID.randomUUID();

        //ensure the userId is passed as-is:
        expect(factory.getLdapContext(eq(userId), isA(Object.class))).andReturn(createNiceMock(LdapContext.class));
        replay(factory);

        realm.getAuthenticationInfo(new AuthenticationToken() {
            @Override
            public Object getPrincipal() {
                return userId;
            }

            @Override
            public Object getCredentials() {
                return "secret";
            }
        });
        verify(factory);
    }

    @Test
    void testGetUserDnNullArgument() {
        assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> {
            realm.getUserDn(null);
        });
    }

    @Test
    void testGetUserDnWithOutPrefixAndSuffix() {
        realm = new DefaultLdapRealm() {
            @Override
            protected String getUserDnPrefix() {
                return null;
            }

            @Override
            protected String getUserDnSuffix() {
                return null;
            }
        };
        String principal = "foo";
        String userDn = realm.getUserDn(principal);
        assertThat(userDn).isEqualTo(principal);
    }
}
