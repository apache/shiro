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
package org.apache.shiro.web.util;

import org.apache.shiro.SecurityUtils;
import org.apache.shiro.crypto.CryptoException;
import org.apache.shiro.lang.util.StringUtils;
import org.apache.shiro.mgt.AbstractRememberMeManager;
import org.apache.shiro.mgt.DefaultSecurityManager;
import org.apache.shiro.mgt.SessionsSecurityManager;
import org.apache.shiro.session.Session;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.subject.support.DefaultSubjectContext;
import org.apache.shiro.web.env.EnvironmentLoader;
import org.apache.shiro.web.env.WebEnvironment;
import org.apache.shiro.web.filter.AccessControlFilter;
import org.apache.shiro.web.servlet.Cookie;
import org.apache.shiro.web.servlet.SimpleCookie;
import org.apache.shiro.web.session.mgt.DefaultWebSessionManager;
import org.owasp.encoder.Encode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;

/**
 * Simple utility class for operations used across multiple class hierarchies in the web framework code.
 * <p/>
 * Some methods in this class were copied from the Spring Framework so we didn't have to re-invent the wheel,
 * and in these cases, we have retained all license, copyright and author information.
 *
 * @since 0.9
 */
@SuppressWarnings({"checkstyle:MethodCount", "checkstyle:JavadocVariable"})
public final class WebUtils {

    public static final String SERVLET_REQUEST_KEY = ServletRequest.class.getName() + "_SHIRO_THREAD_CONTEXT_KEY";
    public static final String SERVLET_RESPONSE_KEY = ServletResponse.class.getName() + "_SHIRO_THREAD_CONTEXT_KEY";

    public static final String ALLOW_BACKSLASH = "org.apache.shiro.web.ALLOW_BACKSLASH";

    /**
     * System property that opts into storing {@link SavedRequest} in an encrypted {@value #SAVED_REQUEST_KEY}
     * cookie instead of creating a server-side {@link Session} when {@link #saveRequest(ServletRequest, ServletResponse)}
     * is called.
     * <p/>
     * Note that {@link org.apache.shiro.web.mgt.CookieRememberMeManager} generates a per-JVM cipher key by default;
     * clustered or restart-tolerant deployments should configure a static cipher key so saved-request cookies remain
     * decryptable across nodes and restarts (otherwise redirects fall back to the configured fallback URL).
     *
     * @since 3.1.0
     */
    public static final String SAVE_REQUEST_IN_COOKIE = "org.apache.shiro.web.SAVE_REQUEST_IN_COOKIE";

    /**
     * {@link org.apache.shiro.session.Session Session} key used to save a request and later restore it,
     * for example when redirecting to a
     * requested page after login, equal to {@code shiroSavedRequest}.
     */
    public static final String SAVED_REQUEST_KEY = "shiroSavedRequest";

    /**
     * Standard Servlet 2.3+ spec request attributes for include URI and paths.
     * <p>If included via a RequestDispatcher, the current resource will see the
     * originating request. Its own URI and paths are exposed as request attributes.
     */
    public static final String INCLUDE_REQUEST_URI_ATTRIBUTE = RequestDispatcher.INCLUDE_REQUEST_URI;
    public static final String INCLUDE_CONTEXT_PATH_ATTRIBUTE = RequestDispatcher.INCLUDE_CONTEXT_PATH;
    public static final String INCLUDE_SERVLET_PATH_ATTRIBUTE = RequestDispatcher.INCLUDE_SERVLET_PATH;
    public static final String INCLUDE_PATH_INFO_ATTRIBUTE = RequestDispatcher.INCLUDE_PATH_INFO;
    public static final String INCLUDE_QUERY_STRING_ATTRIBUTE = RequestDispatcher.INCLUDE_QUERY_STRING;

    /**
     * Standard Servlet 2.4+ spec request attributes for forward URI and paths.
     * <p>If forwarded to via a RequestDispatcher, the current resource will see its
     * own URI and paths. The originating URI and paths are exposed as request attributes.
     */
    public static final String FORWARD_REQUEST_URI_ATTRIBUTE = RequestDispatcher.FORWARD_REQUEST_URI;
    public static final String FORWARD_CONTEXT_PATH_ATTRIBUTE = RequestDispatcher.FORWARD_CONTEXT_PATH;
    public static final String FORWARD_SERVLET_PATH_ATTRIBUTE = RequestDispatcher.FORWARD_SERVLET_PATH;
    public static final String FORWARD_PATH_INFO_ATTRIBUTE = RequestDispatcher.FORWARD_PATH_INFO;
    public static final String FORWARD_QUERY_STRING_ATTRIBUTE = RequestDispatcher.FORWARD_QUERY_STRING;

    /**
     * Default character encoding to use when <code>request.getCharacterEncoding</code>
     * returns <code>null</code>, according to the Servlet spec.
     *
     * @see jakarta.servlet.ServletRequest#getCharacterEncoding
     */
    public static final String DEFAULT_CHARACTER_ENCODING = "ISO-8859-1";

    private static final int MAX_SAVED_REQUEST_COOKIE_LENGTH = 3800;
    private static final String SAVED_REQUEST_CLEARED_ATTR = WebUtils.class.getName() + ".SAVED_REQUEST_CLEARED";

    private static boolean isAllowBackslash = Boolean.getBoolean(ALLOW_BACKSLASH);
    private static boolean isSaveRequestInCookie = Boolean.getBoolean(SAVE_REQUEST_IN_COOKIE);

    private static final Logger LOGGER = LoggerFactory.getLogger(WebUtils.class);

    private WebUtils() {
    }

    /**
     * Return the path within the web application for the given request.
     * Detects include request URL if called within a RequestDispatcher include.
     * <p/>
     * For example, for a request to URL
     * <p/>
     * <code>http://www.somehost.com/myapp/my/url.jsp</code>,
     * <p/>
     * for an application deployed to <code>/mayapp</code> (the application's context path), this method would return
     * <p/>
     * <code>/my/url.jsp</code>.
     *
     * @param request current HTTP request
     * @return the path within the web application
     * @throws IllegalStateException if the path cannot be normalized (e.g. it
     * traverses above the root, {@code "/.."}) or is empty. Callers must fail closed
     * instead of operating on a {@code null} path, which would otherwise bypass the
     * filter chain.
     */
    public static String getPathWithinApplication(HttpServletRequest request) {
        String path = normalize(removeSemicolon(getServletPath(request) + getPathInfo(request)));
        if (path == null || path.isEmpty()) {
            String servletPath = getServletPath(request);
            String pathInfo = getPathInfo(request);
            throw new IllegalStateException("Unable to normalize path: " + servletPath + pathInfo);
        }
        return path;
    }

    /**
     * Return the request URI for the given request, detecting an include request
     * URL if called within a RequestDispatcher include.
     * <p>As the value returned by <code>request.getRequestURI()</code> is <i>not</i>
     * decoded by the servlet container, this method will decode it.
     * <p>The URI that the web container resolves <i>should</i> be correct, but some
     * containers like JBoss/Jetty incorrectly include ";" strings like ";jsessionid"
     * in the URI. This method cuts off such incorrect appendices.
     *
     * @param request current HTTP request
     * @return the request URI
     * @deprecated use getPathWithinApplication() to get the path minus the context path,
     * or call HttpServletRequest.getRequestURI() directly from your code.
     */
    @Deprecated
    public static String getRequestUri(HttpServletRequest request) {
        String uri = (String) request.getAttribute(INCLUDE_REQUEST_URI_ATTRIBUTE);
        if (uri == null) {
            uri = request.getRequestURI();
        }
        return normalize(decodeAndCleanUriString(request, uri));
    }

    private static String getServletPath(HttpServletRequest request) {
        String servletPath = (String) request.getAttribute(INCLUDE_SERVLET_PATH_ATTRIBUTE);
        return servletPath != null ? servletPath : valueOrEmpty(request.getServletPath());
    }

    private static String getPathInfo(HttpServletRequest request) {
        String pathInfo = (String) request.getAttribute(INCLUDE_PATH_INFO_ATTRIBUTE);
        return pathInfo != null ? pathInfo : valueOrEmpty(request.getPathInfo());
    }

    private static String valueOrEmpty(String input) {
        if (input == null) {
            return "";
        }
        return input;
    }

    /**
     * Normalize a relative URI path that may have relative values ("/./",
     * "/../", and so on ) it it.  <strong>WARNING</strong> - This method is
     * useful only for normalizing application-generated paths.  It does not
     * try to perform security checks for malicious input.
     * Normalize operations were was happily taken from org.apache.catalina.util.RequestUtil in
     * Tomcat trunk, r939305
     *
     * @param path Relative path to be normalized
     * @return normalized path
     */
    public static String normalize(String path) {
        return normalize(path, isAllowBackslash);
    }

    /**
     * Normalize a relative URI path that may have relative values ("/./",
     * "/../", and so on ) it it.  <strong>WARNING</strong> - This method is
     * useful only for normalizing application-generated paths.  It does not
     * try to perform security checks for malicious input.
     * Normalize operations were was happily taken from org.apache.catalina.util.RequestUtil in
     * Tomcat trunk, r939305
     *
     * @param path             Relative path to be normalized
     * @param replaceBackSlash Should '\\' be replaced with '/'
     * @return normalized path
     */
    @SuppressWarnings({"checkstyle:CyclomaticComplexity", "checkstyle:NPathComplexity"})
    private static String normalize(String path, boolean replaceBackSlash) {

        if (path == null) {
            return null;
        }

        // Create a place for the normalized path
        String normalized = path;

        if (replaceBackSlash && normalized.indexOf('\\') >= 0) {
            normalized = normalized.replace('\\', '/');
        }

        if (normalized.equals("/.")) {
            return "/";
        }

        // Add a leading "/" if necessary
        if (!normalized.startsWith("/")) {
            normalized = "/" + normalized;
        }

        // Resolve occurrences of "//" in the normalized path
        while (true) {
            int index = normalized.indexOf("//");
            if (index < 0) {
                break;
            }
            normalized = normalized.substring(0, index) + normalized.substring(index + 1);
        }

        // Resolve occurrences of "/./" in the normalized path
        while (true) {
            int index = normalized.indexOf("/./");
            if (index < 0) {
                break;
            }
            normalized = normalized.substring(0, index) + normalized.substring(index + 2);
        }

        // Resolve occurrences of "/../" in the normalized path
        while (true) {
            int index = normalized.indexOf("/../");
            if (index < 0) {
                break;
            }
            if (index == 0) {
                // Trying to go outside our context
                return (null);
            }
            int index2 = normalized.lastIndexOf('/', index - 1);
            normalized = normalized.substring(0, index2) + normalized.substring(index + 3);
        }

        // Return the normalized path that we have completed
        return (normalized);

    }


    /**
     * Decode the supplied URI string and strips any extraneous portion after a ';'.
     *
     * @param request the incoming HttpServletRequest
     * @param uri     the application's URI string
     * @return the supplied URI string stripped of any extraneous portion after a ';'.
     */
    private static String decodeAndCleanUriString(HttpServletRequest request, String uri) {
        uri = decodeRequestString(request, uri);
        return removeSemicolon(uri);
    }

    private static String removeSemicolon(String uri) {
        int semicolonIndex = uri.indexOf(';');
        return (semicolonIndex != -1 ? uri.substring(0, semicolonIndex) : uri);
    }

    /**
     * Return the context path for the given request, detecting an include request
     * URL if called within a RequestDispatcher include.
     * <p>As the value returned by <code>request.getContextPath()</code> is <i>not</i>
     * decoded by the servlet container, this method will decode it.
     *
     * @param request current HTTP request
     * @return the context path
     */
    public static String getContextPath(HttpServletRequest request) {
        String contextPath = (String) request.getAttribute(INCLUDE_CONTEXT_PATH_ATTRIBUTE);
        if (contextPath == null) {
            contextPath = request.getContextPath();
        }
        contextPath = normalize(decodeRequestString(request, contextPath));
        if ("/".equals(contextPath)) {
            // the normalize method will return a "/" and includes on Jetty, will also be a "/".
            contextPath = "";
        }
        return contextPath;
    }

    /**
     * Find the Shiro {@link WebEnvironment} for this web application, which is typically loaded via the
     * {@link org.apache.shiro.web.env.EnvironmentLoaderListener}.
     * <p/>
     * This implementation rethrows an exception that happened on environment startup to differentiate between a failed
     * environment startup and no environment at all.
     *
     * @param sc ServletContext to find the web application context for
     * @return the root WebApplicationContext for this web app
     * @throws IllegalStateException if the root WebApplicationContext could not be found
     * @see org.apache.shiro.web.env.EnvironmentLoader#ENVIRONMENT_ATTRIBUTE_KEY
     * @since 1.2
     */
    public static WebEnvironment getRequiredWebEnvironment(ServletContext sc)
            throws IllegalStateException {

        WebEnvironment we = getWebEnvironment(sc);
        if (we == null) {
            throw new IllegalStateException("No WebEnvironment found: no EnvironmentLoaderListener registered?");
        }
        return we;
    }

    /**
     * Find the Shiro {@link WebEnvironment} for this web application, which is typically loaded via
     * {@link org.apache.shiro.web.env.EnvironmentLoaderListener}.
     * <p/>
     * This implementation rethrows an exception that happened on environment startup to differentiate between a failed
     * environment startup and no environment at all.
     *
     * @param sc ServletContext to find the web application context for
     * @return the root WebApplicationContext for this web app, or <code>null</code> if none
     * @see org.apache.shiro.web.env.EnvironmentLoader#ENVIRONMENT_ATTRIBUTE_KEY
     * @since 1.2
     */
    public static WebEnvironment getWebEnvironment(ServletContext sc) {
        return getWebEnvironment(sc, EnvironmentLoader.ENVIRONMENT_ATTRIBUTE_KEY);
    }

    /**
     * Find the Shiro {@link WebEnvironment} for this web application.
     *
     * @param sc       ServletContext to find the web application context for
     * @param attrName the name of the ServletContext attribute to look for
     * @return the desired WebEnvironment for this web app, or <code>null</code> if none
     * @since 1.2
     */
    public static WebEnvironment getWebEnvironment(ServletContext sc, String attrName) {
        if (sc == null) {
            throw new IllegalArgumentException("ServletContext argument must not be null.");
        }
        Object attr = sc.getAttribute(attrName);
        if (attr == null) {
            return null;
        }
        if (attr instanceof RuntimeException) {
            throw (RuntimeException) attr;
        }
        if (attr instanceof Error) {
            throw (Error) attr;
        }
        if (attr instanceof Exception) {
            throw new IllegalStateException((Exception) attr);
        }
        if (!(attr instanceof WebEnvironment)) {
            throw new IllegalStateException("Context attribute is not of type WebEnvironment: " + attr);
        }
        return (WebEnvironment) attr;
    }


    /**
     * Decode the given source string with a URLDecoder. The encoding will be taken
     * from the request, falling back to the default "ISO-8859-1".
     * <p>The default implementation uses <code>URLDecoder.decode(input, enc)</code>.
     *
     * @param request current HTTP request
     * @param source  the String to decode
     * @return the decoded String
     * @see #DEFAULT_CHARACTER_ENCODING
     * @see jakarta.servlet.ServletRequest#getCharacterEncoding
     * @see java.net.URLDecoder#decode(String, java.nio.charset.Charset)
     * @see java.net.URLDecoder#decode(String, String)
     * @see java.net.URLDecoder#decode(String)
     */
    @SuppressWarnings("deprecation")
    public static String decodeRequestString(HttpServletRequest request, String source) {
        String enc = determineEncoding(request);
        try {
            return URLDecoder.decode(source, enc);
        } catch (UnsupportedEncodingException ex) {
            if (LOGGER.isWarnEnabled()) {
                LOGGER.warn("Could not decode request string [" + Encode.forHtml(source)
                        + "] with encoding '" + Encode.forHtml(enc)
                        + "': falling back to platform default encoding; exception message: " + ex.getMessage());
            }
            return URLDecoder.decode(source, StandardCharsets.UTF_8);
        }
    }

    /**
     * Determine the encoding for the given request.
     * Can be overridden in subclasses.
     * <p>The default implementation checks the request's
     * {@link ServletRequest#getCharacterEncoding() character encoding}, and if that
     * <code>null</code>, falls back to the {@link #DEFAULT_CHARACTER_ENCODING}.
     *
     * @param request current HTTP request
     * @return the encoding for the request (never <code>null</code>)
     * @see jakarta.servlet.ServletRequest#getCharacterEncoding()
     */
    protected static String determineEncoding(HttpServletRequest request) {
        String enc = request.getCharacterEncoding();
        if (enc == null) {
            enc = DEFAULT_CHARACTER_ENCODING;
        }
        return enc;
    }

    /*
     * Returns {@code true} IFF the specified {@code SubjectContext}:
     * <ol>
     * <li>A {@link WebSubjectContext} instance</li>
     * <li>The {@code WebSubjectContext}'s request/response pair are not null</li>
     * <li>The request is an {@link HttpServletRequest} instance</li>
     * <li>The response is an {@link HttpServletResponse} instance</li>
     * </ol>
     *
     * @param context the SubjectContext to check to see if it is HTTP compatible.
     * @return {@code true} IFF the specified context has HTTP request/response objects, {@code false} otherwise.
     * @since 1.0
     */

    public static boolean isWeb(Object requestPairSource) {
        return requestPairSource instanceof RequestPairSource && isWeb((RequestPairSource) requestPairSource);
    }

    public static boolean isHttp(Object requestPairSource) {
        return requestPairSource instanceof RequestPairSource && isHttp((RequestPairSource) requestPairSource);
    }

    public static ServletRequest getRequest(Object requestPairSource) {
        if (requestPairSource instanceof RequestPairSource) {
            return ((RequestPairSource) requestPairSource).getServletRequest();
        }
        return null;
    }

    public static ServletResponse getResponse(Object requestPairSource) {
        if (requestPairSource instanceof RequestPairSource) {
            return ((RequestPairSource) requestPairSource).getServletResponse();
        }
        return null;
    }

    public static HttpServletRequest getHttpRequest(Object requestPairSource) {
        ServletRequest request = getRequest(requestPairSource);
        if (request instanceof HttpServletRequest) {
            return (HttpServletRequest) request;
        }
        return null;
    }

    public static HttpServletResponse getHttpResponse(Object requestPairSource) {
        ServletResponse response = getResponse(requestPairSource);
        if (response instanceof HttpServletResponse) {
            return (HttpServletResponse) response;
        }
        return null;
    }

    private static boolean isWeb(RequestPairSource source) {
        ServletRequest request = source.getServletRequest();
        ServletResponse response = source.getServletResponse();
        return request != null && response != null;
    }

    private static boolean isHttp(RequestPairSource source) {
        ServletRequest request = source.getServletRequest();
        ServletResponse response = source.getServletResponse();
        return request instanceof HttpServletRequest && response instanceof HttpServletResponse;
    }

    /**
     * Returns {@code true} if a session is allowed to be created for a subject-associated request, {@code false}
     * otherwise.
     * <p/>
     * <b>This method exists for Shiro's internal framework needs and should never be called by Shiro end-users.  It
     * could be changed/removed at any time.</b>
     *
     * @param requestPairSource a {@link RequestPairSource} instance, almost always a
     *                          {@link org.apache.shiro.web.subject.WebSubject WebSubject} instance.
     * @return {@code true} if a session is allowed to be created for a subject-associated request, {@code false}
     * otherwise.
     */
    public static boolean isSessionCreationEnabled(Object requestPairSource) {
        if (requestPairSource instanceof RequestPairSource) {
            RequestPairSource source = (RequestPairSource) requestPairSource;
            return isSessionCreationEnabled(source.getServletRequest());
        }
        //by default
        return true;
    }

    /**
     * Returns {@code true} if a session is allowed to be created for a subject-associated request, {@code false}
     * otherwise.
     * <p/>
     * <b>This method exists for Shiro's internal framework needs and should never be called by Shiro end-users.  It
     * could be changed/removed at any time.</b>
     *
     * @param request incoming servlet request.
     * @return {@code true} if a session is allowed to be created for a subject-associated request, {@code false}
     * otherwise.
     */
    public static boolean isSessionCreationEnabled(ServletRequest request) {
        if (request != null) {
            Object val = request.getAttribute(DefaultSubjectContext.SESSION_CREATION_ENABLED);
            if (val != null && val instanceof Boolean) {
                return (Boolean) val;
            }
        }
        //by default
        return true;
    }

    /**
     * A convenience method that merely casts the incoming <code>ServletRequest</code> to an
     * <code>HttpServletRequest</code>:
     * <p/>
     * <code>return (HttpServletRequest)request;</code>
     * <p/>
     * Logic could be changed in the future for logging or throwing an meaningful exception in
     * non HTTP request environments (e.g. Portlet API).
     *
     * @param request the incoming ServletRequest
     * @return the <code>request</code> argument casted to an <code>HttpServletRequest</code>.
     */
    public static HttpServletRequest toHttp(ServletRequest request) {
        return (HttpServletRequest) request;
    }

    /**
     * A convenience method that merely casts the incoming <code>ServletResponse</code> to an
     * <code>HttpServletResponse</code>:
     * <p/>
     * <code>return (HttpServletResponse)response;</code>
     * <p/>
     * Logic could be changed in the future for logging or throwing an meaningful exception in
     * non HTTP request environments (e.g. Portlet API).
     *
     * @param response the outgoing ServletResponse
     * @return the <code>response</code> argument casted to an <code>HttpServletResponse</code>.
     */
    public static HttpServletResponse toHttp(ServletResponse response) {
        return (HttpServletResponse) response;
    }

    /**
     * Redirects the current request to a new URL based on the given parameters.
     *
     * @param request          the servlet request.
     * @param response         the servlet response.
     * @param url              the URL to redirect the user to.
     * @param queryParams      a map of parameters that should be set as request parameters for the new request.
     * @param contextRelative  true if the URL is relative to the servlet context path, or false if the URL is absolute.
     * @param http10Compatible whether to stay compatible with HTTP 1.0 clients.
     * @throws java.io.IOException if thrown by response methods.
     */
    public static void issueRedirect(ServletRequest request, ServletResponse response, String url,
                                     Map<String, ?> queryParams, boolean contextRelative,
                                     boolean http10Compatible) throws IOException {
        RedirectView view = new RedirectView(url, contextRelative, http10Compatible);
        view.renderMergedOutputModel(queryParams, toHttp(request), toHttp(response));
    }

    /**
     * Redirects the current request to a new URL based on the given parameters and default values
     * for unspecified parameters.
     *
     * @param request  the servlet request.
     * @param response the servlet response.
     * @param url      the URL to redirect the user to.
     * @throws java.io.IOException if thrown by response methods.
     */
    public static void issueRedirect(ServletRequest request, ServletResponse response, String url) throws IOException {
        issueRedirect(request, response, url, null, true, true);
    }

    /**
     * Redirects the current request to a new URL based on the given parameters and default values
     * for unspecified parameters.
     *
     * @param request     the servlet request.
     * @param response    the servlet response.
     * @param url         the URL to redirect the user to.
     * @param queryParams a map of parameters that should be set as request parameters for the new request.
     * @throws java.io.IOException if thrown by response methods.
     */
    public static void issueRedirect(ServletRequest request,
                                     ServletResponse response, String url, Map<String, ?> queryParams) throws IOException {
        issueRedirect(request, response, url, queryParams, true, true);
    }

    /**
     * Redirects the current request to a new URL based on the given parameters and default values
     * for unspecified parameters.
     *
     * @param request         the servlet request.
     * @param response        the servlet response.
     * @param url             the URL to redirect the user to.
     * @param queryParams     a map of parameters that should be set as request parameters for the new request.
     * @param contextRelative true if the URL is relative to the servlet context path, or false if the URL is absolute.
     * @throws java.io.IOException if thrown by response methods.
     */
    public static void issueRedirect(ServletRequest request,
                                     ServletResponse response, String url, Map<String, ?> queryParams, boolean contextRelative)
            throws IOException {
        issueRedirect(request, response, url, queryParams, contextRelative, true);
    }

    /**
     * <p>Checks to see if a request param is considered true using a loose matching strategy for
     * general values that indicate that something is true or enabled, etc.</p>
     * <p/>
     * <p>Values that are considered "true" include (case-insensitive): true, t, 1, enabled, y, yes, on.</p>
     *
     * @param request   the servlet request
     * @param paramName @return true if the param value is considered true or false if it isn't.
     * @return true if the given parameter is considered "true" - false otherwise.
     */
    @SuppressWarnings("checkstyle:BooleanExpressionComplexity")
    public static boolean isTrue(ServletRequest request, String paramName) {
        String value = getCleanParam(request, paramName);
        return value != null
                && (value.equalsIgnoreCase("true")
                || value.equalsIgnoreCase("t")
                || value.equalsIgnoreCase("1")
                || value.equalsIgnoreCase("enabled")
                || value.equalsIgnoreCase("y")
                || value.equalsIgnoreCase("yes")
                || value.equalsIgnoreCase("on"));
    }

    /**
     * Convenience method that returns a request parameter value, first running it through
     * {@link StringUtils#clean(String)}.
     *
     * @param request   the servlet request.
     * @param paramName the parameter name.
     * @return the clean param value, or null if the param does not exist or is empty.
     */
    public static String getCleanParam(ServletRequest request, String paramName) {
        return StringUtils.clean(request.getParameter(paramName));
    }

    public static void saveRequest(ServletRequest request) {
        Subject subject = SecurityUtils.getSubject();
        Session session = subject.getSession();
        HttpServletRequest httpRequest = toHttp(request);
        SavedRequest savedRequest = new SavedRequest(httpRequest);
        session.setAttribute(SAVED_REQUEST_KEY, savedRequest);
    }

    /**
     * Saves the incoming request so the user can be redirected back to it after authentication.
     * <p/>
     * When {@link #SAVE_REQUEST_IN_COOKIE} is enabled and a cipher is available on the configured
     * {@link AbstractRememberMeManager}, {@code GET} requests are stored in an encrypted {@value #SAVED_REQUEST_KEY}
     * cookie (up to the 4KB cookie limit) instead of creating a server-side session; non-{@code GET} requests are not
     * saved in cookie mode because {@link #redirectToSavedRequest} only redirects {@code GET} requests. Otherwise, this
     * delegates to {@link #saveRequest(ServletRequest)}.
     *
     * @param request  the incoming request
     * @param response the outgoing response
     * @since 3.1.0
     */
    public static void saveRequest(ServletRequest request, ServletResponse response) {
        if (!isSaveRequestInCookie
                || !(request instanceof HttpServletRequest httpRequest)
                || !(response instanceof HttpServletResponse httpResponse)) {
            saveRequest(request);
            return;
        }
        if (!AccessControlFilter.GET_METHOD.equalsIgnoreCase(httpRequest.getMethod())) {
            return;
        }
        String rawPath = httpRequest.getRequestURI();
        if (rawPath == null) {
            return;
        }
        String path = httpRequest.getQueryString() != null ? rawPath + "?" + httpRequest.getQueryString() : rawPath;
        Optional<String> encrypted = getRememberMeManager()
                .map(rmm -> encrypt(path, rmm))
                .filter(value -> value.length() <= MAX_SAVED_REQUEST_COOKIE_LENGTH);
        if (encrypted.isPresent()) {
            httpRequest.removeAttribute(SAVED_REQUEST_CLEARED_ATTR);
            Cookie cookie = createSavedRequestCookie();
            cookie.setValue(encrypted.get());
            cookie.setMaxAge(getCookieAge(httpRequest, SecurityUtils.getSecurityManager()));
            cookie.saveTo(httpRequest, httpResponse);
            return;
        }
        saveRequest(request);
    }

    public static SavedRequest getAndClearSavedRequest(ServletRequest request) {
        return getAndClearSavedRequest(request, getHttpResponse(SecurityUtils.getSubject()));
    }

    /**
     * Returns the previously saved request and clears it from the cookie (if {@code response} is an
     * {@link HttpServletResponse}) and any existing {@link Session}.
     *
     * @param request  the incoming request
     * @param response the outgoing response, or {@code null} if unavailable
     * @return the saved request, or {@code null} if none was found
     * @since 3.1.0
     */
    public static SavedRequest getAndClearSavedRequest(ServletRequest request, ServletResponse response) {
        SavedRequest savedRequest = getSavedRequest(request);
        // Mark cleared on this request so subsequent getSavedRequest calls see null even though request cookies remain unchanged
        request.setAttribute(SAVED_REQUEST_CLEARED_ATTR, Boolean.TRUE);
        if (request instanceof HttpServletRequest httpRequest && response instanceof HttpServletResponse httpResponse) {
            Cookie cookie = createSavedRequestCookie();
            if (cookie.readValue(httpRequest, httpResponse) != null) {
                cookie.removeFrom(httpRequest, httpResponse);
            }
        }
        Subject subject = SecurityUtils.getSubject();
        Session session = subject.getSession(false);
        if (session != null) {
            session.removeAttribute(SAVED_REQUEST_KEY);
        }
        return savedRequest;
    }

    public static SavedRequest getSavedRequest(ServletRequest request) {
        if (isSaveRequestInCookie && request instanceof HttpServletRequest httpRequest
                && !Boolean.TRUE.equals(httpRequest.getAttribute(SAVED_REQUEST_CLEARED_ATTR))) {
            SavedRequest cookieRequest = readSavedRequestFromCookie(httpRequest);
            if (cookieRequest != null) {
                return cookieRequest;
            }
        }
        SavedRequest savedRequest = null;
        Subject subject = SecurityUtils.getSubject();
        Session session = subject.getSession(false);
        if (session != null) {
            savedRequest = (SavedRequest) session.getAttribute(SAVED_REQUEST_KEY);
        }
        return savedRequest;
    }

    private static Cookie createSavedRequestCookie() {
        SimpleCookie cookie = new SimpleCookie(SAVED_REQUEST_KEY);
        cookie.setSecure(true);
        return cookie;
    }

    /**
     * Resolves the {@link AbstractRememberMeManager} from the active {@link org.apache.shiro.mgt.SecurityManager}
     * if one is configured with a {@link org.apache.shiro.crypto.cipher.CipherService}.
     *
     * @return the configured remember-me manager, or empty if unavailable
     * @since 3.1.0
     */
    public static Optional<AbstractRememberMeManager> getRememberMeManager() {
        org.apache.shiro.mgt.SecurityManager sm = SecurityUtils.getSecurityManager();
        if (SecurityUtils.isSecurityManagerTypeOf(sm, DefaultSecurityManager.class)) {
            DefaultSecurityManager dsm = SecurityUtils.getSecurityManager(DefaultSecurityManager.class);
            if (dsm.getRememberMeManager() instanceof AbstractRememberMeManager rmm
                    && rmm.getCipherService() != null) {
                return Optional.of(rmm);
            }
        }
        return Optional.empty();
    }

    /**
     * Extracts the {@link DefaultWebSessionManager} from the given {@link org.apache.shiro.mgt.SecurityManager},
     * if present.
     *
     * @param securityManager the security manager to inspect
     * @return the native web session manager, or {@code null}
     * @since 3.1.0
     */
    public static DefaultWebSessionManager getNativeSessionManager(org.apache.shiro.mgt.SecurityManager securityManager) {
        org.apache.shiro.mgt.SecurityManager unwrapped =
                SecurityUtils.unwrapSecurityManager(securityManager, org.apache.shiro.mgt.SecurityManager.class, type -> false);
        if (unwrapped instanceof SessionsSecurityManager ssm
                && ssm.getSessionManager() instanceof DefaultWebSessionManager manager) {
            return manager;
        }
        return null;
    }

    /**
     * Returns the cookie max-age in seconds matching the active session timeout, defaulting to one hour
     * if the container does not expose a session timeout.
     *
     * @param request         the incoming request
     * @param securityManager the active security manager
     * @return cookie max-age in seconds
     * @since 3.1.0
     */
    public static int getCookieAge(ServletRequest request, org.apache.shiro.mgt.SecurityManager securityManager) {
        DefaultWebSessionManager nativeSessionManager = getNativeSessionManager(securityManager);
        if (nativeSessionManager != null) {
            return (int) Duration.ofMillis(nativeSessionManager.getGlobalSessionTimeout()).toSeconds();
        }
        ServletContext servletContext = request.getServletContext();
        if (servletContext == null) {
            return (int) Duration.ofHours(1).toSeconds();
        }
        try {
            return (int) Duration.ofMinutes(servletContext.getSessionTimeout()).toSeconds();
        } catch (NoSuchMethodError noSuchMethodError) {
            LOGGER.debug("ServletContext.getSessionTimeout() not supported", noSuchMethodError);
            return (int) Duration.ofHours(1).toSeconds();
        }
    }

    /**
     * Encrypts a UTF-8 string payload and Base64-encodes the ciphertext using the given
     * {@link AbstractRememberMeManager}.
     *
     * @param value             plaintext string
     * @param rememberMeManager the remember-me manager supplying the cipher and encryption key
     * @return Base64-encoded ciphertext, or {@code null} if encryption is unavailable or fails
     * @since 3.1.0
     */
    public static String encrypt(String value, AbstractRememberMeManager rememberMeManager) {
        if (value == null || rememberMeManager == null || rememberMeManager.getCipherService() == null
                || rememberMeManager.getEncryptionCipherKey() == null) {
            return null;
        }
        try {
            byte[] encrypted = rememberMeManager.getCipherService()
                    .encrypt(value.getBytes(StandardCharsets.UTF_8), rememberMeManager.getEncryptionCipherKey())
                    .getBytes();
            return Base64.getUrlEncoder().withoutPadding().encodeToString(encrypted);
        } catch (CryptoException e) {
            LOGGER.debug("Failed to encrypt", e);
            return null;
        }
    }

    /**
     * Decrypts a byte payload using the given {@link AbstractRememberMeManager}'s cipher service.
     *
     * @param encrypted         encrypted bytes
     * @param rememberMeManager the remember-me manager supplying the cipher and decryption key
     * @return the decrypted UTF-8 string, or {@code null} if decryption fails
     * @since 3.1.0
     */
    public static String decrypt(byte[] encrypted, AbstractRememberMeManager rememberMeManager) {
        if (rememberMeManager == null || rememberMeManager.getCipherService() == null
                || rememberMeManager.getDecryptionCipherKey() == null) {
            return null;
        }
        try {
            return new String(rememberMeManager.getCipherService()
                    .decrypt(encrypted, rememberMeManager.getDecryptionCipherKey()).getClonedBytes(),
                    StandardCharsets.UTF_8);
        } catch (CryptoException e) {
            LOGGER.debug("Failed to decrypt", e);
            return null;
        }
    }

    /**
     * Base64-decodes and decrypts a string payload using the given {@link AbstractRememberMeManager}.
     *
     * @param encrypted         Base64-encoded ciphertext
     * @param rememberMeManager the remember-me manager supplying the cipher and decryption key
     * @return the decrypted UTF-8 string, or {@code null} if decoding or decryption fails
     * @since 3.1.0
     */
    public static String decrypt(String encrypted, AbstractRememberMeManager rememberMeManager) {
        if (!StringUtils.hasText(encrypted)) {
            return null;
        }
        try {
            return decrypt(Base64.getUrlDecoder().decode(encrypted), rememberMeManager);
        } catch (IllegalArgumentException e) {
            LOGGER.debug("Failed to decode", e);
            return null;
        }
    }

    /**
     * Validates and normalizes a saved-request URI string against the current request's context path,
     * rejecting external, opaque, non-canonical, or cross-context targets.
     *
     * @param savedRequest raw path (with optional query string) or URI string
     * @param request      the incoming HTTP request
     * @return the normalized path and query string, or {@code null} if invalid
     * @since 3.1.0
     */
    public static String normalizeSavedRequest(String savedRequest, HttpServletRequest request) {
        if (savedRequest == null || savedRequest.isBlank()) {
            return null;
        }
        try {
            URI uri = URI.create(savedRequest);
            String rawPath = uri.getRawPath();
            if (rawPath == null || !rawPath.startsWith("/")) {
                return null;
            }
            String path = uri.getPath();
            if (!path.equals(normalize(path)) || path.indexOf('\\') >= 0 || !isWithinContextPath(path, request)) {
                return null;
            }
            String rawQuery = uri.getRawQuery();
            return rawQuery != null ? rawPath + "?" + rawQuery : rawPath;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isWithinContextPath(String path, HttpServletRequest request) {
        String contextPath = getContextPath(request);
        return contextPath == null || contextPath.isEmpty()
                || path.equals(contextPath) || path.startsWith(contextPath + "/");
    }

    private static SavedRequest readSavedRequestFromCookie(HttpServletRequest request) {
        String encoded = createSavedRequestCookie().readValue(request, null);
        if (!StringUtils.hasText(encoded)) {
            return null;
        }
        String decrypted = getRememberMeManager()
                .map(rmm -> decrypt(encoded, rmm))
                .orElse(null);
        String normalized = normalizeSavedRequest(decrypted, request);
        if (normalized == null) {
            return null;
        }
        String[] parts = normalized.split("\\?", 2);
        return new SavedRequest(AccessControlFilter.GET_METHOD, parts[0], parts.length > 1 ? parts[1] : null);
    }

    /**
     * Redirects the to the request url from a previously
     * {@link #saveRequest(jakarta.servlet.ServletRequest) saved} request, or if there is no saved request, redirects the
     * end user to the specified {@code fallbackUrl}.  If there is no saved request or fallback url, this method
     * throws an {@link IllegalStateException}.
     * <p/>
     * This method is primarily used to support a common login scenario - if an unauthenticated user accesses a
     * page that requires authentication, it is expected that request is
     * {@link #saveRequest(jakarta.servlet.ServletRequest) saved} first and then redirected to the login page. Then,
     * after a successful login, this method can be called to redirect them back to their originally requested URL, a
     * nice usability feature.
     *
     * @param request     the incoming request
     * @param response    the outgoing response
     * @param fallbackUrl the fallback url to redirect to if there is no saved request available.
     * @throws IllegalStateException if there is no saved request and the {@code fallbackUrl} is {@code null}.
     * @throws IOException           if there is an error redirecting
     * @since 1.0
     */
    public static void redirectToSavedRequest(ServletRequest request, ServletResponse response, String fallbackUrl)
            throws IOException {
        String successUrl = null;
        boolean contextRelative = true;
        SavedRequest savedRequest = WebUtils.getAndClearSavedRequest(request, response);
        if (savedRequest != null && savedRequest.getMethod().equalsIgnoreCase(AccessControlFilter.GET_METHOD)) {
            successUrl = savedRequest.getRequestUrl();
            contextRelative = false;
        }

        if (successUrl == null) {
            successUrl = fallbackUrl;
        }

        if (successUrl == null) {
            throw new IllegalStateException("Success URL not available via saved request or via the "
                    + "successUrlFallback method parameter. One of these must be non-null for "
                    + "issueSuccessRedirect() to work.");
        }

        WebUtils.issueRedirect(request, response, successUrl, null, contextRelative);
    }

    public static boolean isAllowBackslash() {
        return isAllowBackslash;
    }

    /**
     * Returns whether {@link #saveRequest(ServletRequest, ServletResponse)} stores {@code GET} requests in an
     * encrypted cookie instead of the {@link Session}.
     *
     * @return {@code true} if {@value #SAVE_REQUEST_IN_COOKIE} is enabled
     * @since 3.1.0
     */
    public static boolean isSaveRequestInCookie() {
        return isSaveRequestInCookie;
    }

    /**
     * Reload System properties.
     * If relevant system property is modified ,this method needs to be called to take effect.
     * There are properties <code>org.apache.shiro.web.ALLOW_BACKSLASH</code> and
     * <code>org.apache.shiro.web.SAVE_REQUEST_IN_COOKIE</code> that need attention.
     */
    public static void reloadSystemProperties() {
        isAllowBackslash = Boolean.getBoolean(ALLOW_BACKSLASH);
        isSaveRequestInCookie = Boolean.getBoolean(SAVE_REQUEST_IN_COOKIE);
    }

}
