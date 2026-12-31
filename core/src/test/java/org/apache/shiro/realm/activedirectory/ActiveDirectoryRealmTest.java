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
package org.apache.shiro.realm.activedirectory;

import java.util.Optional;
import org.apache.shiro.SecurityUtils;
import org.apache.shiro.UnavailableSecurityManagerException;
import org.apache.shiro.authc.AccountException;
import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.IncorrectCredentialsException;
import org.apache.shiro.authc.SimpleAccount;
import org.apache.shiro.authc.SimpleAuthenticationInfo;
import org.apache.shiro.authc.UsernamePasswordToken;
import org.apache.shiro.authc.credential.CredentialsMatcher;
import org.apache.shiro.authz.AuthorizationInfo;
import org.apache.shiro.authz.SimpleAuthorizationInfo;
import org.apache.shiro.cache.MemoryConstrainedCacheManager;
import org.apache.shiro.crypto.hash.Hash;
import org.apache.shiro.ini.IniSecurityManagerFactory;
import org.apache.shiro.lang.util.Factory;
import org.apache.shiro.lang.util.LifecycleUtils;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.mgt.SecurityManager;
import org.apache.shiro.realm.AuthorizingRealm;
import org.apache.shiro.realm.UserIdPrincipal;
import org.apache.shiro.realm.UsernamePrincipal;
import org.apache.shiro.realm.ldap.LdapContextFactory;
import org.apache.shiro.subject.ImmutablePrincipalCollection;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.ThreadContext;
import org.easymock.Capture;
import org.easymock.CaptureType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.naming.ldap.LdapContext;
import javax.naming.ldap.Rdn;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.fail;
import static org.apache.shiro.test.AbstractShiroTest.GLOBAL_SECURITY_MANAGER_RESOURCE;
import static org.easymock.EasyMock.anyObject;
import static org.easymock.EasyMock.anyString;
import static org.easymock.EasyMock.capture;
import static org.easymock.EasyMock.createMock;
import static org.easymock.EasyMock.createNiceMock;
import static org.easymock.EasyMock.eq;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.verify;


/**
 * Simple test case for ActiveDirectoryRealm.
 * <p/>
 * todo:  While the original incarnation of this test case does not actually test the
 * heart of ActiveDirectoryRealm (no meaningful implementation of queryForLdapAccount, etc.) it obviously should.
 * This version was intended to mimic my current usage scenario in an effort to debug upgrade issues which were not related
 * to LDAP connectivity.
 */
@ResourceLock(GLOBAL_SECURITY_MANAGER_RESOURCE)
public class ActiveDirectoryRealmTest {

    private static final String USERNAME = "testuser";
    private static final String PASSWORD = "password";
    private static final int USER_ID = 12345;
    private static final String ROLE = "admin";

    DefaultSecurityManager securityManager;
    AuthorizingRealm realm;

    @BeforeEach
    public void setup() {
        ThreadContext.remove();
        realm = new TestActiveDirectoryRealm();
        securityManager = new DefaultSecurityManager(realm);
        SecurityUtils.setSecurityManager(securityManager);
    }

    @AfterEach
    public void tearDown() {
        SecurityUtils.setSecurityManager(null);
        securityManager.destroy();
        ThreadContext.remove();
    }

    @Test
    void testDefaultConfig() {
        String localhost = "localhost";
        Subject subject = SecurityUtils.getSubject();
        subject.login(new UsernamePasswordToken(USERNAME, PASSWORD, localhost));
        assertThat(subject.isAuthenticated()).isTrue();
        assertThat(subject.hasRole(ROLE)).isTrue();


        UsernamePrincipal usernamePrincipal = subject.getPrincipals().oneByType(UsernamePrincipal.class);
        assertThat(usernamePrincipal.getUsername()).isEqualTo(USERNAME);

        UserIdPrincipal userIdPrincipal = subject.getPrincipals().oneByType(UserIdPrincipal.class);
        assertThat(userIdPrincipal.getUserId()).isEqualTo(USER_ID);

        assertThat(realm.hasRole(subject.getPrincipals(), ROLE)).isTrue();

        subject.logout();
    }

    @Test
    void testExistingUserSuffix() throws Exception {
        // suffix case matches configure suffix
        assertExistingUserSuffix(USERNAME, "testuser@ExAmple.COM");

        // suffix matches user entry
        assertExistingUserSuffix(USERNAME + "@example.com", "testuser@example.com");
        assertExistingUserSuffix(USERNAME + "@EXAMPLE.com", "testuser@EXAMPLE.com");
    }

    @Test
    void testInitialization() {
        try {
            // Initialize AD Realm
            @SuppressWarnings("deprecation")
            Factory<SecurityManager> factory = new IniSecurityManagerFactory(
                    "classpath:org/apache/shiro/realm/activedirectory/AdRealm.withPrincipalSuffix.ini");
            SecurityUtils.setSecurityManager(factory.getInstance());
            // Destroy Realm
            SecurityManager securityManager = SecurityUtils.getSecurityManager();
            LifecycleUtils.destroy(securityManager);
        } catch (UnavailableSecurityManagerException e) {
        }
        SecurityUtils.setSecurityManager(null);
    }

    @Test
    void usernameForAuthenticationWithDnAndSuffix() {
        var activeDirectoryRealm = new ActiveDirectoryRealm();
        activeDirectoryRealm.setPrincipalSuffix("@example.com");

        String dn = "CN=my_name,OU=Development,OU=Special Accounts,DC=mycompany,DC=com";

        assertThat(activeDirectoryRealm.getUsernameWithSuffixOrFullDN(dn))
                .isEqualTo(Rdn.escapeValue(dn) + "@example.com");
    }

    @Test
    void usernameForAuthenticationWithDn() {
        var activeDirectoryRealm = new ActiveDirectoryRealm();

        String dn = "CN=my_name,OU=Development,OU=Special Accounts,DC=mycompany,DC=com";

        assertThat(activeDirectoryRealm.getUsernameWithSuffixOrFullDN(dn))
                .isEqualTo(dn);
    }

    @Test
    void testUsernameForAuthenticationWithUsername() {
        var activeDirectoryRealm = new ActiveDirectoryRealm();

        assertThat(activeDirectoryRealm.getUsernameWithSuffixOrFullDN("test,user"))
                .isEqualTo("test\\,user");
    }

    @Test
    void authenticationUsesDnWithoutEscaping() throws Exception {
        var activeDirectoryRealm = new ActiveDirectoryRealm();
        LdapContextFactory factory = createMock(LdapContextFactory.class);
        LdapContext ldapContext = createNiceMock(LdapContext.class);

        String dn = "CN=my_name,OU=Development,OU=Special Accounts,DC=mycompany,DC=com";

        expect(factory.getLdapContext(eq(dn), anyObject())).andReturn(ldapContext);
        replay(factory);

        UsernamePasswordToken token = new UsernamePasswordToken(dn, PASSWORD);

        activeDirectoryRealm.queryForAuthenticationInfo(token, factory);

        verify(factory);
    }

    @Test
    void emptyUsernameIsRejectedBeforeBind() {
        var activeDirectoryRealm = new ActiveDirectoryRealm();
        LdapContextFactory factory = createMock(LdapContextFactory.class);
        replay(factory);

        // Arrays.asList() because List.of() does not allow null
        for (String username : Arrays.asList(null, "", " ", "\t")) {
            // some directories treat an empty DN as an anonymous bind even when a password is sent
            for (String password : List.of("", "anything")) {
                var token = new UsernamePasswordToken(username, password);
                assertThatThrownBy(() -> activeDirectoryRealm.queryForAuthenticationInfo(token, factory))
                        .as("username [%s], password [%s]", username, password)
                        .isInstanceOf(AccountException.class);
            }
        }
        // no LDAP bind must have been attempted
        verify(factory);
    }

    @Test
    void cachedInfoHoldsSaltedHashInsteadOfPassword() throws Exception {
        var activeDirectoryRealm = new ActiveDirectoryRealm();
        LdapContextFactory factory = createMock(LdapContextFactory.class);
        // the second and third attempt are answered from the cache
        expect(factory.getLdapContext(eq((Object) USERNAME), eq((Object) PASSWORD)))
                .andReturn(createNiceMock(LdapContext.class)).once();
        replay(factory);
        activeDirectoryRealm.setLdapContextFactory(factory);
        activeDirectoryRealm.setCacheManager(new MemoryConstrainedCacheManager());
        activeDirectoryRealm.setAuthenticationCachingEnabled(true);

        activeDirectoryRealm.getAuthenticationInfo(new UsernamePasswordToken(USERNAME, PASSWORD));
        activeDirectoryRealm.getAuthenticationInfo(new UsernamePasswordToken(USERNAME, PASSWORD));
        assertThatThrownBy(() -> activeDirectoryRealm.getAuthenticationInfo(new UsernamePasswordToken(USERNAME, "wrong")))
                .isInstanceOf(IncorrectCredentialsException.class);

        assertThat(activeDirectoryRealm.getAuthenticationCache().get(USERNAME).getCredentials()).isInstanceOf(Hash.class);
        verify(factory);
    }

    @Test
    void authorizationUsesDnWithoutEscaping() throws Exception {
        var activeDirectoryRealm = new ActiveDirectoryRealm();

        LdapContext ldapContext = createNiceMock(LdapContext.class);
        NamingEnumeration<SearchResult> results = createNiceMock(NamingEnumeration.class);

        String dn = "CN=my_name,OU=Development,OU=Special Accounts,DC=mycompany,DC=com";

        Capture<Object[]> captureArgs = Capture.newInstance(CaptureType.ALL);

        expect(ldapContext.search(
                anyString(),
                anyString(),
                capture(captureArgs),
                anyObject(SearchControls.class)))
                .andReturn(results);

        replay(ldapContext);

        activeDirectoryRealm.getRoleNamesForUser(dn, ldapContext);

        Object[] searchArguments = captureArgs.getValue();

        assertThat(searchArguments[0]).isEqualTo(dn);

        verify(ldapContext);
    }

    public void assertExistingUserSuffix(String username, String expectedPrincipalName) throws Exception {

        LdapContext ldapContext = createMock(LdapContext.class);
        NamingEnumeration<SearchResult> results = createMock(NamingEnumeration.class);
        Capture<Object[]> captureArgs = Capture.newInstance(CaptureType.ALL);
        expect(ldapContext.search(anyString(), anyString(), capture(captureArgs), anyObject(SearchControls.class)))
                .andReturn(results);
        replay(ldapContext);

        var activeDirectoryRealm = new ActiveDirectoryRealm();
        activeDirectoryRealm.setPrincipalSuffix("@ExAmple.COM");

        SecurityManager securityManager = new DefaultSecurityManager(activeDirectoryRealm);
        Subject subject = new Subject.Builder(securityManager).buildSubject();
        subject.execute(() -> {

            try {
                activeDirectoryRealm.getRoleNamesForUser(username, ldapContext);
            } catch (NamingException e) {
                fail("Unexpected NamingException thrown during test");
            }
        });

        Object[] args = captureArgs.getValue();
        assertThat(args).hasSize(1);
        assertThat(args[0]).isEqualTo(expectedPrincipalName);
    }

    public static class TestActiveDirectoryRealm extends ActiveDirectoryRealm {

        /*--------------------------------------------
        |         C O N S T R U C T O R S           |
            ============================================*/
        CredentialsMatcher credentialsMatcher;

        public TestActiveDirectoryRealm() {
            super();


            credentialsMatcher = new CredentialsMatcher() {
                @Override
                public boolean doCredentialsMatch(AuthenticationToken object, AuthenticationInfo object1) {
                    return true;
                }

                @Override
                public Optional<AuthenticationInfo> createSimulatedCredentials() {
                    return Optional.of(new SimpleAuthenticationInfo(USERNAME, PASSWORD, "ad"));
                }
            };

            setCredentialsMatcher(credentialsMatcher);
        }

        @Override
        protected AuthenticationInfo doGetAuthenticationInfo(AuthenticationToken token) throws AuthenticationException {
            SimpleAccount account = (SimpleAccount) super.doGetAuthenticationInfo(token);

            if (account != null) {
                var principals = new ImmutablePrincipalCollection.Builder();
                principals.addPrincipal(new UserIdPrincipal(USER_ID), getName());
                principals.addPrincipal(new UsernamePrincipal(USERNAME), getName());
                account.setPrincipals(principals.build());
            }

            return account;

        }

        @Override
        protected AuthorizationInfo doGetAuthorizationInfo(PrincipalCollection principals) {
            Set<String> roles = new HashSet<>();
            roles.add(ROLE);
            return new SimpleAuthorizationInfo(roles);
        }

        // override ldap query because i don't care about testing that piece in this case
        @Override
        protected AuthenticationInfo queryForAuthenticationInfo(AuthenticationToken token,
                                                                LdapContextFactory ldapContextFactory) {
            return new SimpleAccount(token.getPrincipal(), token.getCredentials(), getName());
        }
    }

}
