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
package org.apache.shiro.session.mgt;

import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.session.ExpiredSessionException;
import org.apache.shiro.session.InvalidSessionException;
import org.apache.shiro.session.Session;
import org.apache.shiro.session.SessionListener;
import org.apache.shiro.session.SessionListenerAdapter;
import org.apache.shiro.session.StoppedSessionException;
import org.apache.shiro.session.mgt.eis.SessionDAO;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.util.ThreadContext;
import org.easymock.EasyMock;
import org.easymock.IArgumentMatcher;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.fail;
import static org.easymock.EasyMock.createMock;
import static org.easymock.EasyMock.eq;
import static org.easymock.EasyMock.expect;
import static org.easymock.EasyMock.expectLastCall;
import static org.easymock.EasyMock.replay;
import static org.easymock.EasyMock.reset;
import static org.easymock.EasyMock.verify;

/**
 * Unit test for the {@link DefaultSessionManager DefaultSessionManager} implementation.
 */
@Isolated
public class DefaultSessionManagerTest {

    DefaultSessionManager sm;

    @BeforeEach
    public void setup() {
        ThreadContext.remove();
        sm = new DefaultSessionManager();
    }

    @AfterEach
    public void tearDown() {
        sm.destroy();
        ThreadContext.remove();
    }

    public void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("checkstyle:MagicNumber")
    @Test
    void testGlobalTimeout() {
        long timeout = 1000;
        sm.setGlobalSessionTimeout(timeout);
        Session session = sm.start(null);
        assertThat(session).isNotNull();
        assertThat(session.getId()).isNotNull();
        assertThat(timeout).isEqualTo(session.getTimeout());
    }

    @Test
    void testSessionListenerStartNotification() {
        final boolean[] started = new boolean[1];
        SessionListener listener = new SessionListenerAdapter() {
            @Override
            public void onStart(Session session) {
                started[0] = true;
            }
        };
        sm.getSessionListeners().add(listener);
        sm.start(null);
        assertThat(started[0]).isTrue();
    }

    @Test
    void testSessionListenerStopNotification() {
        final boolean[] stopped = new boolean[1];
        SessionListener listener = new SessionListenerAdapter() {
            @Override
            public void onStop(Session session) {
                stopped[0] = true;
            }
        };
        sm.getSessionListeners().add(listener);
        Session session = sm.start(null);
        sm.stop(new DefaultSessionKey(session.getId()));
        assertThat(stopped[0]).isTrue();
    }

    //asserts fix for SHIRO-388:
    //Ensures that a session attribute can be accessed in the listener without
    //causing a stack overflow exception.
    @Test
    void testSessionListenerStopNotificationWithReadAttribute() {
        final boolean[] stopped = new boolean[1];
        final String[] value = new String[1];
        SessionListener listener = new SessionListenerAdapter() {
            @Override
            public void onStop(Session session) {
                stopped[0] = true;
                value[0] = (String) session.getAttribute("foo");
            }
        };
        sm.getSessionListeners().add(listener);
        Session session = sm.start(null);
        session.setAttribute("foo", "bar");

        sm.stop(new DefaultSessionKey(session.getId()));

        assertThat(stopped[0]).isTrue();
        assertThat(value[0]).isEqualTo("bar");
    }

    @SuppressWarnings("checkstyle:MagicNumber")
    @Test
    void testSessionListenerExpiredNotification() {
        final boolean[] expired = new boolean[1];
        SessionListener listener = new SessionListenerAdapter() {
            @Override
            public void onExpiration(Session session) {
                expired[0] = true;
            }
        };
        sm.getSessionListeners().add(listener);
        sm.setGlobalSessionTimeout(100);
        Session session = sm.start(null);
        sleep(150);
        try {
            sm.checkValid(new DefaultSessionKey(session.getId()));
            fail("check should have thrown an exception.");
        } catch (InvalidSessionException expected) {
            //do nothing - expected.
        }
        assertThat(expired[0]).isTrue();
    }

    @SuppressWarnings("checkstyle:MagicNumber")
    @Test
    void testSessionDeleteOnExpiration() {
        sm.setGlobalSessionTimeout(100);

        SessionDAO sessionDAO = createMock(SessionDAO.class);
        sm.setSessionDAO(sessionDAO);

        String sessionId1 = UUID.randomUUID().toString();
        final SimpleSession session1 = new SimpleSession();
        session1.setId(sessionId1);

        final Session[] activeSession = new SimpleSession[] {session1};
        sm.setSessionFactory(new SessionFactory() {
            @Override
            public Session createSession(SessionContext initData) {
                return activeSession[0];
            }
        });

        expect(sessionDAO.create(eq(session1))).andReturn(sessionId1);
        sessionDAO.update(eq(session1));
        expectLastCall().anyTimes();
        replay(sessionDAO);
        Session session = sm.start(null);
        assertThat(session).isNotNull();
        verify(sessionDAO);
        reset(sessionDAO);

        expect(sessionDAO.readSession(sessionId1)).andReturn(session1).anyTimes();
        sessionDAO.update(eq(session1));
        replay(sessionDAO);
        sm.setTimeout(new DefaultSessionKey(sessionId1), 1);
        verify(sessionDAO);
        reset(sessionDAO);

        sleep(20);

        expect(sessionDAO.readSession(sessionId1)).andReturn(session1);
        //update's the stop timestamp
        sessionDAO.update(eq(session1));
        sessionDAO.delete(session1);
        replay(sessionDAO);

        //Try to access the same session, but it should throw an UnknownSessionException due to timeout:
        try {
            sm.getTimeout(new DefaultSessionKey(sessionId1));
            fail("Session with id [" + sessionId1 + "] should have expired due to timeout.");
        } catch (ExpiredSessionException expected) {
            //expected
        }

        //verify that the delete call was actually made on the DAO
        verify(sessionDAO);
    }

    /**
     * Tests a bug introduced by SHIRO-443, where a custom sessionValidationScheduler would not be started.
     */
    @Test
    void testEnablingOfCustomSessionValidationScheduler() {

        // using the default impl of sessionValidationScheduler, as the but effects any scheduler we set directly via
        // sessionManager.setSessionValidationScheduler(), commonly used in INI configuration.
        ExecutorServiceSessionValidationScheduler sessionValidationScheduler = new ExecutorServiceSessionValidationScheduler();
        DefaultSessionManager sessionManager = new DefaultSessionManager();
        sessionManager.setSessionValidationScheduler(sessionValidationScheduler);

        // starting a session will trigger the starting of the validator
        try {
            sessionManager.start(null);

            // now sessionValidationScheduler should be enabled
            assertThat(sessionValidationScheduler.isEnabled()).as("sessionValidationScheduler was not enabled").isTrue();
        } finally {
            // cleanup after test
            sessionManager.destroy();
        }
    }

    /**
     * Tests SHIRO-317: session is read from the DAO once per Subject execution and isolated across executions.
     */
    @Test
    void testSessionIsReadOncePerExecution() {
        SessionDAO sessionDAO = createMock(SessionDAO.class);
        sm.setSessionDAO(sessionDAO);
        sm.setSessionValidationSchedulerEnabled(false);

        DefaultSecurityManager securityManager = new DefaultSecurityManager();
        securityManager.setSessionManager(sm);

        String sessionId = UUID.randomUUID().toString();
        SimpleSession session = new SimpleSession();
        session.setId(sessionId);
        session.setAttribute("role", "admin");

        // Expect exactly 2 readSession calls total: once in the first execution, once in the second execution.
        expect(sessionDAO.readSession(sessionId)).andReturn(session).times(2);
        sessionDAO.update(session);
        expectLastCall().times(2);
        replay(sessionDAO);

        try {
            Subject subject = new Subject.Builder(securityManager).buildSubject();
            subject.execute(() -> {
                SessionKey key = new DefaultSessionKey(sessionId);
                assertThat(sm.getAttribute(key, "role")).isEqualTo("admin");
                assertThat(sm.getTimeout(key)).isEqualTo(session.getTimeout());
                sm.touch(key);
                sm.setAttribute(key, "k", "v");
                assertThat(sm.getAttribute(key, "k")).isEqualTo("v");
                return null;
            });

            // A separate execution must read from the DAO again rather than leaking across scopes.
            subject.execute(() -> {
                SessionKey key = new DefaultSessionKey(sessionId);
                assertThat(sm.getAttribute(key, "k")).isEqualTo("v");
                return null;
            });

            verify(sessionDAO);
        } finally {
            securityManager.destroy();
        }
    }

    /**
     * Tests SHIRO-317: stopping a session evicts it from the execution cache.
     */
    @Test
    void testStoppedSessionIsEvictedFromExecutionCache() {
        SessionDAO sessionDAO = createMock(SessionDAO.class);
        sm.setSessionDAO(sessionDAO);
        sm.setSessionValidationSchedulerEnabled(false);
        sm.setDeleteInvalidSessions(false);

        DefaultSecurityManager securityManager = new DefaultSecurityManager();
        securityManager.setSessionManager(sm);

        String sessionId = UUID.randomUUID().toString();
        SimpleSession session = new SimpleSession();
        session.setId(sessionId);

        expect(sessionDAO.readSession(sessionId)).andReturn(session).times(2);
        sessionDAO.update(session);
        expectLastCall().times(2);
        replay(sessionDAO);

        try {
            Subject subject = new Subject.Builder(securityManager).buildSubject();
            subject.execute(() -> {
                SessionKey key = new DefaultSessionKey(sessionId);
                sm.getTimeout(key);
                sm.stop(key);
                assertThatThrownBy(() -> sm.getTimeout(key)).isInstanceOf(StoppedSessionException.class);
                return null;
            });

            verify(sessionDAO);
        } finally {
            securityManager.destroy();
        }
    }

    /**
     * Tests SHIRO-317: disabling sessionRequestCacheEnabled restores per-call DAO reads.
     */
    @Test
    void testDisablingSessionRequestCacheReadsFromDaoEachTime() {
        SessionDAO sessionDAO = createMock(SessionDAO.class);
        sm.setSessionDAO(sessionDAO);
        sm.setSessionValidationSchedulerEnabled(false);
        sm.setSessionRequestCacheEnabled(false);

        DefaultSecurityManager securityManager = new DefaultSecurityManager();
        securityManager.setSessionManager(sm);

        String sessionId = UUID.randomUUID().toString();
        SimpleSession session = new SimpleSession();
        session.setId(sessionId);

        expect(sessionDAO.readSession(sessionId)).andReturn(session).times(3);
        replay(sessionDAO);

        try {
            Subject subject = new Subject.Builder(securityManager).buildSubject();
            subject.execute(() -> {
                SessionKey key = new DefaultSessionKey(sessionId);
                sm.getTimeout(key);
                sm.getHost(key);
                sm.getLastAccessTime(key);
                return null;
            });

            verify(sessionDAO);
        } finally {
            securityManager.destroy();
        }
    }

    /**
     * Tests SHIRO-317: two DefaultSessionManager instances sharing an execution scope do not leak cached sessions.
     */
    @Test
    void testMultipleSessionManagersDoNotShareCachedSessions() {
        SessionDAO firstDao = createMock(SessionDAO.class);
        sm.setSessionDAO(firstDao);
        sm.setSessionValidationSchedulerEnabled(false);

        DefaultSessionManager secondManager = new DefaultSessionManager();
        SessionDAO secondDao = createMock(SessionDAO.class);
        secondManager.setSessionDAO(secondDao);
        secondManager.setSessionValidationSchedulerEnabled(false);

        DefaultSecurityManager securityManager = new DefaultSecurityManager();
        securityManager.setSessionManager(sm);

        String sharedSessionId = UUID.randomUUID().toString();
        SimpleSession firstSession = new SimpleSession();
        firstSession.setId(sharedSessionId);
        firstSession.setAttribute("source", "first");

        SimpleSession secondSession = new SimpleSession();
        secondSession.setId(sharedSessionId);
        secondSession.setAttribute("source", "second");

        expect(firstDao.readSession(sharedSessionId)).andReturn(firstSession).once();
        expect(secondDao.readSession(sharedSessionId)).andReturn(secondSession).once();
        replay(firstDao, secondDao);

        try {
            Subject subject = new Subject.Builder(securityManager).buildSubject();
            subject.execute(() -> {
                SessionKey key = new DefaultSessionKey(sharedSessionId);
                assertThat(sm.getAttribute(key, "source")).isEqualTo("first");
                assertThat(secondManager.getAttribute(key, "source")).isEqualTo("second");
                assertThat(sm.getAttribute(key, "source")).isEqualTo("first");
                assertThat(secondManager.getAttribute(key, "source")).isEqualTo("second");
                return null;
            });

            verify(firstDao, secondDao);
        } finally {
            secondManager.destroy();
            securityManager.destroy();
        }
    }

    /**
     * Tests SHIRO-317: eviction still clears cached entries even if caching is disabled before stop/delete.
     */
    @Test
    void testEvictionWorksEvenWhenCachingIsDisabledMidExecution() {
        SessionDAO sessionDAO = createMock(SessionDAO.class);
        sm.setSessionDAO(sessionDAO);
        sm.setSessionValidationSchedulerEnabled(false);
        sm.setDeleteInvalidSessions(false);

        DefaultSecurityManager securityManager = new DefaultSecurityManager();
        securityManager.setSessionManager(sm);

        String sessionId = UUID.randomUUID().toString();
        SimpleSession session = new SimpleSession();
        session.setId(sessionId);

        expect(sessionDAO.readSession(sessionId)).andReturn(session).times(3);
        sessionDAO.update(session);
        expectLastCall().times(2);
        replay(sessionDAO);

        try {
            Subject subject = new Subject.Builder(securityManager).buildSubject();
            subject.execute(() -> {
                SessionKey key = new DefaultSessionKey(sessionId);
                sm.getTimeout(key);
                sm.setSessionRequestCacheEnabled(false);
                sm.stop(key);
                sm.setSessionRequestCacheEnabled(true);
                assertThatThrownBy(() -> sm.getTimeout(key)).isInstanceOf(StoppedSessionException.class);
                return null;
            });

            verify(sessionDAO);
        } finally {
            securityManager.destroy();
        }
    }

    public static <T extends Session> T eqSessionTimeout(long timeout) {
        EasyMock.reportMatcher(new SessionTimeoutMatcher(timeout));
        return null;
    }

    private static class SessionTimeoutMatcher implements IArgumentMatcher {

        private final long timeout;

        SessionTimeoutMatcher(long timeout) {
            this.timeout = timeout;
        }

        @Override
        public void appendTo(StringBuffer buffer) {
            buffer.append("eqSession(timeout=").append(this.timeout).append(")");
        }

        @Override
        public boolean matches(Object o) {
            return o instanceof Session session && session.getTimeout() == this.timeout;
        }
    }
}
