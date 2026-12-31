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
package org.apache.shiro.web.session.mgt;

import org.apache.shiro.authz.AuthorizationException;
import org.apache.shiro.session.ExpiredSessionException;
import org.apache.shiro.session.InvalidSessionException;
import org.apache.shiro.session.Session;
import org.apache.shiro.session.SessionException;
import org.apache.shiro.session.mgt.AbstractValidatingSessionManager;
import org.apache.shiro.session.mgt.SessionContext;
import org.apache.shiro.session.mgt.SessionKey;
import org.apache.shiro.web.session.HttpServletSession;
import org.apache.shiro.web.util.WebUtils;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.util.concurrent.TimeUnit;


/**
 * SessionManager implementation providing {@link Session} implementations that are merely wrappers for the
 * Servlet container's {@link HttpSession}.
 * <p/>
 * Despite its name, this implementation <em>does not</em> itself manage Sessions since the Servlet container
 * provides the actual management support.  This class mainly exists to 'impersonate' a regular Shiro
 * {@code SessionManager} so it can be pluggable into a normal Shiro configuration in a pure web application.
 * <p/>
 * Note that because this implementation relies on the {@link HttpSession HttpSession}, it is only functional in a
 * servlet container - it is not capable of supporting Sessions for any clients other than those using the HTTP
 * protocol.
 * <p/>
 * Therefore, if you need {@code Session} support for heterogeneous clients (e.g. web browsers,
 * RMI clients, etc.), use the {@link DefaultWebSessionManager DefaultWebSessionManager}
 * instead.  The {@code DefaultWebSessionManager} supports both traditional web-based access as well as non web-based
 * clients.
 *
 * @see DefaultWebSessionManager
 * @since 0.9
 */
public class ServletContainerSessionManager implements WebSessionManager {

    //TODO - complete JavaDoc

    //TODO - read session timeout value from web.xml

    private long maximumSessionLifetime = AbstractValidatingSessionManager.NO_MAXIMUM_SESSION_LIFETIME;

    public ServletContainerSessionManager() {
    }

    /**
     * Returns the {@link #setMaximumSessionLifetime(long) maximum lifetime} of a session.
     *
     * @return the time in milliseconds, or a negative value for no limit.
     * @since 3.0.3
     */
    public long getMaximumSessionLifetime() {
        return maximumSessionLifetime;
    }

    /**
     * Sets the time in milliseconds after which a session expires even if it is still in use.  There is no limit by default.
     * <p/>
     * The session timeout of the servlet container only ends sessions that are idle.  Whoever has got hold of a session ID
     * can keep that session open with one request from time to time.  This setting limits how long that is possible.
     * <p/>
     * The time counts from the {@link HttpSession#getCreationTime() creation} of the {@code HttpSession}, which can be long
     * before the login.  A user who logs in late in such a session has to log in again sooner.
     *
     * @param maximumSessionLifetime the time in milliseconds, or a negative value for no limit.
     * @see AbstractValidatingSessionManager#setMaximumSessionLifetime(long)
     * @since 3.0.3
     */
    public void setMaximumSessionLifetime(long maximumSessionLifetime) {
        this.maximumSessionLifetime = maximumSessionLifetime;
    }

    @Override
    public Session start(SessionContext context) throws AuthorizationException {
        return createSession(context);
    }

    @Override
    public Session getSession(SessionKey key) throws SessionException {
        if (!WebUtils.isHttp(key)) {
            String msg = "SessionKey must be an HTTP compatible implementation.";
            throw new IllegalArgumentException(msg);
        }

        HttpServletRequest request = WebUtils.getHttpRequest(key);

        Session session = null;

        HttpSession httpSession = request.getSession(false);
        if (httpSession != null) {
            validateLifetime(httpSession);
            session = createSession(httpSession, request.getRemoteHost());
        }

        return session;
    }

    private void validateLifetime(HttpSession httpSession) throws InvalidSessionException {
        long lifetime = getMaximumSessionLifetime();
        try {
            if (lifetime >= 0 && System.currentTimeMillis() - httpSession.getCreationTime() > lifetime) {
                httpSession.invalidate();
                throw new ExpiredSessionException("The HTTP session has expired: it is older than the maximum session "
                        + "lifetime of " + TimeUnit.MILLISECONDS.toSeconds(lifetime) + " seconds.");
            }
        } catch (IllegalStateException e) {
            // another request has just invalidated the same session
            throw new InvalidSessionException(e);
        }
    }

    private String getHost(SessionContext context) {
        String host = context.getHost();
        if (host == null) {
            ServletRequest request = WebUtils.getRequest(context);
            if (request != null) {
                host = request.getRemoteHost();
            }
        }
        return host;

    }

    /**
     * @since 1.0
     */
    protected Session createSession(SessionContext sessionContext) throws AuthorizationException {
        if (!WebUtils.isHttp(sessionContext)) {
            String msg = "SessionContext must be an HTTP compatible implementation.";
            throw new IllegalArgumentException(msg);
        }

        HttpServletRequest request = WebUtils.getHttpRequest(sessionContext);

        HttpSession httpSession = request.getSession();

        //SHIRO-240: DO NOT use the 'globalSessionTimeout' value here on the acquired session.
        //see: https://issues.apache.org/jira/browse/SHIRO-240

        String host = getHost(sessionContext);

        return createSession(httpSession, host);
    }

    protected Session createSession(HttpSession httpSession, String host) {
        return new HttpServletSession(httpSession, host);
    }

    /**
     * This implementation always delegates to the servlet container for sessions, so this method returns
     * {@code true} always.
     *
     * @return {@code true} always
     * @since 1.2
     */
    @Override
    public boolean isServletContainerSessions() {
        return true;
    }

}
