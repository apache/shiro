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

import org.apache.shiro.cache.CacheManager;
import org.apache.shiro.cache.CacheManagerAware;
import org.apache.shiro.session.Session;
import org.apache.shiro.session.UnknownSessionException;
import org.apache.shiro.session.mgt.eis.MemorySessionDAO;
import org.apache.shiro.session.mgt.eis.SessionDAO;
import org.apache.shiro.util.ScopedValues;
import org.apache.shiro.util.ThreadContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Serializable;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.Map;
import java.util.Objects;

/**
 * Default business-tier implementation of a {@link ValidatingSessionManager}.  All session CRUD operations are
 * delegated to an internal {@link SessionDAO}.
 *
 * @since 0.1
 */
public class DefaultSessionManager extends AbstractValidatingSessionManager implements CacheManagerAware {
    public static final String SECURE_COOKIE_DISABLED =  "org.apache.shiro.cookie.secure.disabled";

    private static final Logger LOGGER = LoggerFactory.getLogger(DefaultSessionManager.class);

    //todo - move SessionDAO up to AbstractValidatingSessionManager?
    protected SessionDAO sessionDAO;


    private SessionFactory sessionFactory;

    private CacheManager cacheManager;

    private boolean deleteInvalidSessions;

    private boolean sessionRequestCacheEnabled;

    public DefaultSessionManager() {
        this.deleteInvalidSessions = true;
        this.sessionRequestCacheEnabled = true;
        this.sessionFactory = new SimpleSessionFactory();
        this.sessionDAO = new MemorySessionDAO();
    }

    public void setSessionDAO(SessionDAO sessionDAO) {
        this.sessionDAO = sessionDAO;
        applyCacheManagerToSessionDAO();
    }

    public SessionDAO getSessionDAO() {
        return this.sessionDAO;
    }

    /**
     * Returns the {@code SessionFactory} used to generate new {@link Session} instances.  The default instance
     * is a {@link SimpleSessionFactory}.
     *
     * @return the {@code SessionFactory} used to generate new {@link Session} instances.
     * @since 1.0
     */
    public SessionFactory getSessionFactory() {
        return sessionFactory;
    }

    /**
     * Sets the {@code SessionFactory} used to generate new {@link Session} instances.  The default instance
     * is a {@link SimpleSessionFactory}.
     *
     * @param sessionFactory the {@code SessionFactory} used to generate new {@link Session} instances.
     * @since 1.0
     */
    public void setSessionFactory(SessionFactory sessionFactory) {
        this.sessionFactory = sessionFactory;
    }

    /**
     * Returns {@code true} if sessions should be automatically deleted after they are discovered to be invalid,
     * {@code false} if invalid sessions will be manually deleted by some process external to Shiro's control.  The
     * default is {@code true} to ensure no orphans exist in the underlying data store.
     * <h4>Usage</h4>
     * It is ok to set this to {@code false} <b><em>ONLY</em></b> if you have some other process that you manage yourself
     * that periodically deletes invalid sessions from the backing data store over time, such as via a Quartz or Cron
     * job.  If you do not do this, the invalid sessions will become 'orphans' and fill up the data store over time.
     * <p/>
     * This property is provided because some systems need the ability to perform querying/reporting against sessions in
     * the data store, even after they have stopped or expired.  Setting this attribute to {@code false} will allow
     * such querying, but with the caveat that the application developer/configurer deletes the sessions themselves by
     * some other means (cron, quartz, etc.).
     *
     * @return {@code true} if sessions should be automatically deleted after they are discovered to be invalid,
     * {@code false} if invalid sessions will be manually deleted by some process external to Shiro's control.
     * @since 1.0
     */
    public boolean isDeleteInvalidSessions() {
        return deleteInvalidSessions;
    }

    /**
     * Sets whether or not sessions should be automatically deleted after they are discovered to be invalid.  Default
     * value is {@code true} to ensure no orphans will exist in the underlying data store.
     * <h4>WARNING</h4>
     * Only set this value to {@code false} if you are manually going to delete sessions yourself by some process
     * (quartz, cron, etc.) external to Shiro's control.  See the
     * {@link #isDeleteInvalidSessions() isDeleteInvalidSessions()} JavaDoc for more.
     *
     * @param deleteInvalidSessions whether or not sessions should be automatically deleted after they are discovered
     *                              to be invalid.
     * @since 1.0
     */
    @SuppressWarnings({"UnusedDeclaration"})
    public void setDeleteInvalidSessions(boolean deleteInvalidSessions) {
        this.deleteInvalidSessions = deleteInvalidSessions;
    }

    /**
     * Returns {@code true} if resolved sessions are cached for the duration of the active request/execution
     * (via {@link ScopedValues} on Java 25+ or {@link ThreadContext} on earlier Java versions)
     * to avoid repeated {@link SessionDAO#readSession(Serializable)} calls. Defaults to {@code true}.
     *
     * @return {@code true} if per-request session lookup caching is enabled, {@code false} otherwise.
     * @since 3.0.2
     */
    public boolean isSessionRequestCacheEnabled() {
        return sessionRequestCacheEnabled;
    }

    /**
     * Sets whether resolved sessions are cached for the duration of the active request/execution to avoid repeated
     * {@link SessionDAO#readSession(Serializable)} calls.
     *
     * @param sessionRequestCacheEnabled {@code true} to enable per-request session lookup caching, {@code false} to disable.
     * @since 3.0.2
     */
    public void setSessionRequestCacheEnabled(boolean sessionRequestCacheEnabled) {
        this.sessionRequestCacheEnabled = sessionRequestCacheEnabled;
    }

    @Override
    public void setCacheManager(CacheManager cacheManager) {
        this.cacheManager = cacheManager;
        applyCacheManagerToSessionDAO();
    }

    /**
     * Sets the internal {@code CacheManager} on the {@code SessionDAO} if it implements the
     * {@link org.apache.shiro.cache.CacheManagerAware CacheManagerAware} interface.
     * <p/>
     * This method is called after setting a cacheManager via the
     * {@link #setCacheManager(org.apache.shiro.cache.CacheManager) setCacheManager} method <em>em</em> when
     * setting a {@code SessionDAO} via the {@link #setSessionDAO} method to allow it to be propagated
     * in either case.
     *
     * @since 1.0
     */
    private void applyCacheManagerToSessionDAO() {
        if (this.cacheManager != null && this.sessionDAO != null && this.sessionDAO instanceof CacheManagerAware aware) {
            aware.setCacheManager(this.cacheManager);
        }
    }

    @Override
    protected Session doCreateSession(SessionContext context) {
        Session s = newSessionInstance(context);
        if (LOGGER.isTraceEnabled()) {
            LOGGER.trace("Creating session for host {}", s.getHost());
        }
        create(s);
        return s;
    }

    protected Session newSessionInstance(SessionContext context) {
        return getSessionFactory().createSession(context);
    }

    /**
     * Persists the given session instance to an underlying EIS (Enterprise Information System).  This implementation
     * delegates and calls
     * <code>this.{@link SessionDAO sessionDAO}.{@link SessionDAO#create(org.apache.shiro.session.Session) create}(session);<code>
     *
     * @param session the Session instance to persist to the underlying EIS.
     */
    protected void create(Session session) {
        if (LOGGER.isDebugEnabled()) {
            LOGGER.debug("Creating new EIS record for new session instance [" + session + "]");
        }
        sessionDAO.create(session);
        cacheSession(session);
    }

    @Override
    protected void onStop(Session session) {
        if (session instanceof SimpleSession ss) {
            Date stopTs = ss.getStopTimestamp();
            ss.setLastAccessTime(stopTs);
        }
        onChange(session);
        evictCachedSession(session.getId());
    }

    @Override
    protected void afterStopped(Session session) {
        if (isDeleteInvalidSessions()) {
            delete(session);
        }
    }

    @Override
    protected void onExpiration(Session session) {
        if (session instanceof SimpleSession simpleSession) {
            simpleSession.setExpired(true);
        }
        onChange(session);
        evictCachedSession(session.getId());
    }

    @Override
    protected void afterExpired(Session session) {
        if (isDeleteInvalidSessions()) {
            delete(session);
        }
    }

    @Override
    protected void onChange(Session session) {
        sessionDAO.update(session);
    }

    @Override
    protected Session retrieveSession(SessionKey sessionKey) throws UnknownSessionException {
        Serializable sessionId = getSessionId(sessionKey);
        if (sessionId == null) {
            LOGGER.debug("Unable to resolve session ID from SessionKey [{}].  Returning null to indicate a "
                    + "session could not be found.", sessionKey);
            return null;
        }
        Session cached = getCachedSession(sessionId);
        if (cached != null) {
            return cached;
        }
        Session s = retrieveSessionFromDataSource(sessionId);
        if (s == null) {
            //session ID was provided, meaning one is expected to be found, but we couldn't find one:
            String msg = "Could not find session with ID [" + sessionId + "]";
            throw new UnknownSessionException(msg);
        }
        cacheSession(s);
        return s;
    }

    @SuppressWarnings("unchecked")
    private Map<Object, Session> resolveExecutionSessionCache() {
        if (ScopedValues.INSTANCE.isSupported()) {
            return ScopedValues.INSTANCE.getSessionCache();
        }
        Object cache = ThreadContext.get(ThreadContext.SESSION_CACHE_KEY);
        return cache instanceof Map<?, ?> ? (Map<Object, Session>) cache : null;
    }

    private Map<Object, Session> getExecutionSessionCache() {
        return isSessionRequestCacheEnabled() ? resolveExecutionSessionCache() : null;
    }

    private Session getCachedSession(Serializable sessionId) {
        Map<Object, Session> cache = getExecutionSessionCache();
        return cache != null ? cache.get(new CacheKey(this, sessionId)) : null;
    }

    private void cacheSession(Session session) {
        if (session == null || session.getId() == null) {
            return;
        }
        Map<Object, Session> cache = getExecutionSessionCache();
        if (cache != null) {
            cache.put(new CacheKey(this, session.getId()), session);
        }
    }

    private void evictCachedSession(Serializable sessionId) {
        if (sessionId == null) {
            return;
        }
        Map<Object, Session> cache = resolveExecutionSessionCache();
        if (cache != null) {
            cache.remove(new CacheKey(this, sessionId));
        }
    }

    private record CacheKey(DefaultSessionManager manager, Serializable sessionId) {
        @Override
        public boolean equals(Object o) {
            return o instanceof CacheKey other
                    && this.manager == other.manager
                    && Objects.equals(this.sessionId, other.sessionId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(System.identityHashCode(this.manager), this.sessionId);
        }
    }

    protected Serializable getSessionId(SessionKey sessionKey) {
        return sessionKey.getSessionId();
    }

    protected Session retrieveSessionFromDataSource(Serializable sessionId) throws UnknownSessionException {
        return sessionDAO.readSession(sessionId);
    }

    protected void delete(Session session) {
        sessionDAO.delete(session);
        evictCachedSession(session.getId());
    }

    @Override
    protected Collection<Session> getActiveSessions() {
        Collection<Session> active = sessionDAO.getActiveSessions();
        return active != null ? active : Collections.<Session>emptySet();
    }

}
