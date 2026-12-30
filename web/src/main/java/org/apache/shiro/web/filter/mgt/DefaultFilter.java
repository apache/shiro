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
package org.apache.shiro.web.filter.mgt;

import org.apache.shiro.web.filter.InvalidRequestFilter;
import org.apache.shiro.web.filter.authc.AnonymousFilter;
import org.apache.shiro.web.filter.authc.BasicHttpAuthenticationFilter;
import org.apache.shiro.web.filter.authc.BearerHttpAuthenticationFilter;
import org.apache.shiro.web.filter.authc.FormAuthenticationFilter;
import org.apache.shiro.web.filter.authc.LogoutFilter;
import org.apache.shiro.web.filter.authc.NoAccessFilter;
import org.apache.shiro.web.filter.authc.UserFilter;
import org.apache.shiro.web.filter.authz.HttpMethodPermissionFilter;
import org.apache.shiro.web.filter.authz.IpFilter;
import org.apache.shiro.web.filter.authz.PermissionsAuthorizationFilter;
import org.apache.shiro.web.filter.authz.PortFilter;
import org.apache.shiro.web.filter.authz.RolesAuthorizationFilter;
import org.apache.shiro.web.filter.authz.SslFilter;
import org.apache.shiro.web.filter.session.NoSessionCreationFilter;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * Enum representing all of the default Shiro Filter instances available to web applications.  Each filter instance is
 * typically accessible in configuration the {@link #name() name} of the enum constant.
 *
 * @since 1.0
 */
public enum DefaultFilter {

    /**
     * anno filter
     */
    anon(AnonymousFilter.class, AnonymousFilter::new),

    /**
     * authc filter.
     */
    authc(FormAuthenticationFilter.class, FormAuthenticationFilter::new),

    /**
     * authc basic filter.
     */
    authcBasic(BasicHttpAuthenticationFilter.class, BasicHttpAuthenticationFilter::new),

    /**
     * authc bearer filter.
     */
    authcBearer(BearerHttpAuthenticationFilter.class, BearerHttpAuthenticationFilter::new),

    /**
     * ip filter.
     */
    ip(IpFilter.class, IpFilter::new),

    /**
     * logout filter.
     */
    logout(LogoutFilter.class, LogoutFilter::new),

    /**
     * no session creation filter.
     */
    noSessionCreation(NoSessionCreationFilter.class, NoSessionCreationFilter::new),

    /**
     * perms filter.
     */
    perms(PermissionsAuthorizationFilter.class, PermissionsAuthorizationFilter::new),

    /**
     * port filter.
     */
    port(PortFilter.class, PortFilter::new),

    /**
     * rest filter.
     */
    rest(HttpMethodPermissionFilter.class, HttpMethodPermissionFilter::new),

    /**
     * roles filter.
     */
    roles(RolesAuthorizationFilter.class, RolesAuthorizationFilter::new),

    /**
     * ssl filter.
     */
    ssl(SslFilter.class, SslFilter::new),

    /**
     * user filter.
     */
    user(UserFilter.class, UserFilter::new),
    /**
     * invalid request filter.
     */
    invalidRequest(InvalidRequestFilter.class, InvalidRequestFilter::new),
    /**
     * no access filter.
     */
    noAccess(NoAccessFilter.class, NoAccessFilter::new);

    private final Class<? extends Filter> filterClass;
    private final Supplier<? extends Filter> supplier;

    DefaultFilter(Class<? extends Filter> filterClass, Supplier<? extends Filter> supplier) {
        this.filterClass = filterClass;
        this.supplier = supplier;
    }

    public Filter newInstance() {
        return this.supplier.get();
    }

    public Class<? extends Filter> getFilterClass() {
        return this.filterClass;
    }

    public static Map<String, Filter> createInstanceMap(FilterConfig config) {
        Map<String, Filter> filters = new LinkedHashMap<String, Filter>(values().length);
        for (DefaultFilter defaultFilter : values()) {
            Filter filter = defaultFilter.newInstance();
            if (config != null) {
                try {
                    filter.init(config);
                } catch (ServletException e) {
                    String msg = "Unable to correctly init default filter instance of type "
                            + filter.getClass().getName();
                    throw new IllegalStateException(msg, e);
                }
            }
            filters.put(defaultFilter.name(), filter);
        }
        return filters;
    }
}
