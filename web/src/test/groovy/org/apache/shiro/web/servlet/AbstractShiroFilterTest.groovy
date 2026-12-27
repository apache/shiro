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
package org.apache.shiro.web.servlet

import org.junit.jupiter.api.parallel.Isolated

import jakarta.servlet.FilterChain
import jakarta.servlet.FilterConfig
import jakarta.servlet.ServletContext
import jakarta.servlet.http.Cookie
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.apache.shiro.SecurityUtils
import org.apache.shiro.UnavailableSecurityManagerException
import org.apache.shiro.session.Session
import org.apache.shiro.session.StoppedSessionException
import org.apache.shiro.session.mgt.SimpleSession
import org.apache.shiro.session.mgt.eis.SessionDAO
import org.apache.shiro.subject.Subject
import org.apache.shiro.util.ScopedValues
import org.apache.shiro.util.ThreadContext
import org.apache.shiro.web.mgt.DefaultWebSecurityManager
import org.apache.shiro.web.mgt.WebSecurityManager
import org.apache.shiro.web.session.mgt.DefaultWebSessionManager
import org.junit.jupiter.api.Test

import static org.easymock.EasyMock.*
import static org.junit.jupiter.api.Assertions.*

/**
 * Unit tests for the {@link AbstractShiroFilter} implementation.
 */
@Isolated("Uses System Properties and Static Security Manager")
class AbstractShiroFilterTest {

    @Test
    void testInit() {

        SecurityUtils.securityManager = null

        def securityManager = createStrictMock(WebSecurityManager)
        def filterConfig = createStrictMock(FilterConfig)
        def servletContext = createStrictMock(ServletContext)

        expect(filterConfig.servletContext).andReturn servletContext
        expect(filterConfig.getInitParameter(eq(AbstractShiroFilter.STATIC_INIT_PARAM_NAME))).andReturn null

        replay securityManager, filterConfig, servletContext

        AbstractShiroFilter filter = new AbstractShiroFilter() {}
        filter.securityManager = securityManager

        filter.init(filterConfig)

        try {
            SecurityUtils.getSecurityManager()
            fail "AbstractShiroFilter initialization should not have resulted in a static SecurityManager reference."
        } catch (UnavailableSecurityManagerException expected) {
        }

        verify securityManager, filterConfig, servletContext
    }

    @Test
    void testInitWithStaticReference() {

        SecurityUtils.securityManager = null

        def securityManager = createStrictMock(WebSecurityManager)
        def filterConfig = createStrictMock(FilterConfig)
        def servletContext = createStrictMock(ServletContext)

        expect(filterConfig.servletContext).andReturn servletContext
        expect(filterConfig.getInitParameter(eq(AbstractShiroFilter.STATIC_INIT_PARAM_NAME))).andReturn "true"

        replay securityManager, filterConfig, servletContext

        AbstractShiroFilter filter = new AbstractShiroFilter() {}
        filter.securityManager = securityManager

        try {
            filter.init(filterConfig)

            assertSame securityManager, SecurityUtils.securityManager

            verify securityManager, filterConfig, servletContext
        } finally {
            SecurityUtils.securityManager = null
        }
    }

    @Test
    void testSessionReadOncePerFilteredRequest() {
        SessionDAO sessionDAO = createMock(SessionDAO)
        SimpleSession session = new SimpleSession()
        String sessionId = UUID.randomUUID().toString()
        session.setId(sessionId)
        session.setAttribute('user', 'alice')

        expect(sessionDAO.readSession(sessionId)).andReturn(session).once()
        sessionDAO.update(session)
        expectLastCall().times(2)

        def filter = createSessionFilter(sessionDAO, true)
        def request = createRequestWithSessionCookie(sessionId)
        def response = createNiceMock(HttpServletResponse)
        replay(sessionDAO, request, response)

        try {
            FilterChain chain = { req, res ->
                Subject subject = SecurityUtils.getSubject()
                Session s = subject.getSession(false)
                assertNotNull s
                assertEquals 'alice', s.getAttribute('user')
                s.setAttribute('k', 'v')
                assertEquals 'v', s.getAttribute('k')
            } as FilterChain

            filter.doFilterInternal(request, response, chain)
            verify(sessionDAO)
            assertNull currentExecutionSessionCache()
        } finally {
            ((DefaultWebSecurityManager) filter.securityManager).destroy()
        }
    }

    @Test
    void testStoppedSessionIsEvictedDuringFilteredRequest() {
        SessionDAO sessionDAO = createMock(SessionDAO)
        SimpleSession session = new SimpleSession()
        String sessionId = UUID.randomUUID().toString()
        session.setId(sessionId)

        expect(sessionDAO.readSession(sessionId)).andReturn(session).times(2)
        sessionDAO.update(session)
        expectLastCall().times(3)

        def filter = createSessionFilter(sessionDAO, false)
        def request = createRequestWithSessionCookie(sessionId)
        def response = createNiceMock(HttpServletResponse)
        replay(sessionDAO, request, response)

        try {
            FilterChain chain = { req, res ->
                Session s = SecurityUtils.getSubject().getSession(false)
                assertNotNull s
                s.stop()
                assertThrows(StoppedSessionException) {
                    s.getTimeout()
                }
            } as FilterChain

            filter.doFilterInternal(request, response, chain)
            verify(sessionDAO)
            assertNull currentExecutionSessionCache()
        } finally {
            ((DefaultWebSecurityManager) filter.securityManager).destroy()
        }
    }

    private static AbstractShiroFilter createSessionFilter(SessionDAO sessionDAO, boolean deleteInvalidSessions) {
        DefaultWebSessionManager sessionManager = new DefaultWebSessionManager()
        sessionManager.setSessionDAO(sessionDAO)
        sessionManager.setSessionValidationSchedulerEnabled(false)
        sessionManager.setDeleteInvalidSessions(deleteInvalidSessions)

        DefaultWebSecurityManager securityManager = new DefaultWebSecurityManager()
        securityManager.setSessionManager(sessionManager)

        AbstractShiroFilter filter = new AbstractShiroFilter() {}
        filter.setSecurityManager(securityManager)
        filter.setServletContext(createNiceMock(ServletContext))
        return filter
    }

    private static HttpServletRequest createRequestWithSessionCookie(String sessionId) {
        HttpServletRequest request = createNiceMock(HttpServletRequest)
        expect(request.getCookies()).andReturn([new Cookie(ShiroHttpSession.DEFAULT_SESSION_ID_NAME, sessionId)] as Cookie[]).anyTimes()
        return request
    }

    private static Object currentExecutionSessionCache() {
        return ScopedValues.INSTANCE.isSupported()
                ? ScopedValues.INSTANCE.getSessionCache()
                : ThreadContext.get(ThreadContext.SESSION_CACHE_KEY)
    }

}
