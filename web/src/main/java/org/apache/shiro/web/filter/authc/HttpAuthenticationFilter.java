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
package org.apache.shiro.web.filter.authc;

import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.web.util.CorsUtils;
import org.apache.shiro.web.util.WebUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Requires the requesting user to be {@link org.apache.shiro.subject.Subject#isAuthenticated() authenticated} for the
 * request to continue, and if they're not, requires the user to login via the HTTP "Authentication"
 * header (e.g. BASIC, Bearer, etc.) Upon successful login, they're allowed to continue on to the requested resource/url.
 * <p/>
 * Multiple {@link HttpAuthenticationScheme}s can be configured via {@link #setSchemes(List) schemes} (for example in
 * {@code shiro.ini}):
 * <pre>
 * [main]
 * basic = org.apache.shiro.web.filter.authc.BasicHttpAuthenticationScheme
 * bearer = org.apache.shiro.web.filter.authc.BearerHttpAuthenticationScheme
 *
 * authcHttp = org.apache.shiro.web.filter.authc.HttpAuthenticationFilter
 * authcHttp.schemes = $basic, $bearer
 *
 * [urls]
 * /api/** = authcHttp
 * </pre>
 * When no schemes are explicitly configured, HTTP Basic authentication ({@link BasicHttpAuthenticationScheme}) is used
 * by default.
 * <p/>
 * The {@link #onAccessDenied(ServletRequest, ServletResponse)} method will
 * only be called if the subject making the request is not
 * {@link org.apache.shiro.subject.Subject#isAuthenticated() authenticated}
 *
 * @see <a href="https://tools.ietf.org/html/rfc2617">RFC 2617</a>
 * @see <a href="http://en.wikipedia.org/wiki/Basic_access_authentication">Basic Access Authentication</a>
 * @see <a href="https://tools.ietf.org/html/rfc6750#section-2.1">OAuth2 Authorization Request Header Field</a>
 * @since 1.5
 */
public class HttpAuthenticationFilter extends AuthenticatingFilter {

    /**
     * HTTP Authorization header, equal to <code>Authorization</code>
     */
    protected static final String AUTHORIZATION_HEADER = "Authorization";

    /**
     * HTTP Authentication header, equal to <code>WWW-Authenticate</code>
     */
    protected static final String AUTHENTICATE_HEADER = "WWW-Authenticate";

    /**
     * This class's private logger.
     */
    private static final Logger LOGGER = LoggerFactory.getLogger(HttpAuthenticationFilter.class);

    /**
     * The name displayed during the challenge process of authentication, defaults to <code>application</code>
     * and can be overridden by the {@link #setApplicationName(String) setApplicationName} method.
     */
    private String applicationName = "application";

    private boolean allowPreFlightRequests = true;

    private String authcScheme = HttpServletRequest.BASIC_AUTH;

    private String authzScheme = HttpServletRequest.BASIC_AUTH;

    private List<HttpAuthenticationScheme> schemes = List.of();

    public List<HttpAuthenticationScheme> getSchemes() {
        return schemes;
    }

    /**
     * Configures the authentication schemes evaluated in order for incoming requests and challenges.
     * Can be set in {@code shiro.ini} as {@code filter.schemes = $basic, $bearer}.
     *
     * @since 3.1.0
     */
    public void setSchemes(List<HttpAuthenticationScheme> schemes) {
        if (schemes == null || schemes.isEmpty()) {
            throw new IllegalArgumentException("schemes must not be null or empty");
        }
        this.schemes = List.copyOf(schemes);
    }

    /**
     * Returns the name to use in the ServletResponse's <b><code>WWW-Authenticate</code></b> header.
     * <p/>
     * Per RFC 2617, this name is displayed to the end user when they are asked to authenticate.  Unless overridden
     * by the {@link #setApplicationName(String) setApplicationName(String)} method, the default value is 'application'.
     * <p/>
     * Please see {@link #setApplicationName(String) setApplicationName(String)} for an example of how this functions.
     *
     * @return the name to use in the ServletResponse's 'WWW-Authenticate' header.
     */
    public String getApplicationName() {
        return applicationName;
    }

    /**
     * Sets the name to use in the ServletResponse's <b><code>WWW-Authenticate</code></b> header.
     * <p/>
     * Per RFC 2617, this name is displayed to the end user when they are asked to authenticate.  Unless overridden
     * by this method, the default value is &quot;application&quot;
     * <p/>
     * For example, setting this property to the value <b><code>Awesome Webapp</code></b> will result in the
     * following header:
     * <p/>
     * <code>WWW-Authenticate: Basic realm=&quot;<b>Awesome Webapp</b>&quot;</code>
     * <p/>
     * Side note: As you can see from the header text, the HTTP Basic specification calls
     * this the authentication 'realm', but we call this the 'applicationName' instead to avoid confusion with
     * Shiro's Realm constructs.
     *
     * @param applicationName the name to use in the ServletResponse's 'WWW-Authenticate' header.
     */
    public void setApplicationName(String applicationName) {
        this.applicationName = applicationName;
    }

    /**
     * Returns the HTTP <b><code>Authorization</code></b> header value that this filter will respond to as indicating
     * a login request.
     * <p/>
     * Unless overridden by the {@link #setAuthzScheme(String) setAuthzScheme(String)} method, the
     * default value is <code>BASIC</code>.
     *
     * @return the Http 'Authorization' header value that this filter will respond to as indicating a login request
     */
    public String getAuthzScheme() {
        return authzScheme;
    }

    /**
     * Sets the HTTP <b><code>Authorization</code></b> header value that this filter will respond to as indicating a
     * login request.
     * <p/>
     * Unless overridden by this method, the default value is <code>BASIC</code>
     *
     * @param authzScheme the HTTP <code>Authorization</code> header value that this filter will respond to as
     *                    indicating a login request.
     */
    public void setAuthzScheme(String authzScheme) {
        this.authzScheme = authzScheme;
    }

    /**
     * Returns the HTTP <b><code>WWW-Authenticate</code></b> header scheme that this filter will use when sending
     * the HTTP Basic challenge response.  The default value is <code>BASIC</code>.
     *
     * @return the HTTP <code>WWW-Authenticate</code> header scheme that this filter will use when sending the HTTP
     * Basic challenge response.
     * @see #sendChallenge
     */
    public String getAuthcScheme() {
        return authcScheme;
    }

    /**
     * Sets the HTTP <b><code>WWW-Authenticate</code></b> header scheme that this filter will use when sending the
     * HTTP Basic challenge response.  The default value is <code>BASIC</code>.
     *
     * @param authcScheme the HTTP <code>WWW-Authenticate</code> header scheme that this filter will use when
     *                    sending the Http Basic challenge response.
     * @see #sendChallenge
     */
    public void setAuthcScheme(String authcScheme) {
        this.authcScheme = authcScheme;
    }

    /**
     * Sets whether CORS preflight requests are allowed through this filter without authentication. Defaults to
     * {@code true}.
     * <p>
     * A request is treated as a preflight if it is an {@code OPTIONS} request with non-empty {@code Origin} and
     * {@code Access-Control-Request-Method} headers. Both are supplied by the client, so any client, not only a
     * browser, can send a request that is treated as a preflight. Such requests are <em>not</em> answered by this
     * filter; they continue down the filter chain to the application, <b>unauthenticated</b>, including to
     * any {@code OPTIONS} handler, or to any handler that also accepts {@code OPTIONS}
     * (for example, a framework mapping without a restricted HTTP method).
     * <p>
     * If such handlers must be protected, annotate them with the appropriate Shiro authorization annotations,
     * or set this property to {@code false} and place a dedicated CORS filter in front of this one.
     *
     * @param allowPreFlightRequests {@code true} to let preflight requests bypass authentication
     */
    public void setAllowPreFlightRequests(boolean allowPreFlightRequests) {
        this.allowPreFlightRequests = allowPreFlightRequests;
    }

    /**
     * The Basic authentication filter can be configured with a list of HTTP methods to which it should apply. This
     * method ensures that authentication is <em>only</em> required for those HTTP methods specified. For example,
     * if you had the configuration:
     * <pre>
     *    [urls]
     *    /basic/** = authcBasic[POST,PUT,DELETE]
     * </pre>
     * then a GET request would not require authentication but a POST would.
     * <p>
     * Additionally, when {@code allowPreflightRequests} is enabled, any CORS preflight
     * ({@code OPTIONS}) requests are automatically allowed without authentication.
     * This ensures that browsers can properly perform CORS handshakes before
     * sending actual cross-origin requests.
     * </p>
     *
     * @param request     The current HTTP servlet request.
     * @param response    The current HTTP servlet response.
     * @param mappedValue The array of configured HTTP methods as strings. This is empty if no methods are configured.
     */
    @Override
    protected boolean isAccessAllowed(ServletRequest request, ServletResponse response, Object mappedValue) {
        HttpServletRequest httpRequest = WebUtils.toHttp(request);

        if (allowPreFlightRequests && CorsUtils.isPreFlightRequest(httpRequest)) {
            return true;
        }

        String httpMethod = httpRequest.getMethod();

        // Check whether the current request's method requires authentication.
        // If no methods have been configured, then all of them require auth,
        // otherwise only the declared ones need authentication.

        Set<String> methods = httpMethodsFromOptions((String[]) mappedValue);
        // list of methods is in upper case
        boolean authcRequired = methods.isEmpty() || httpMethod == null
                || methods.contains(httpMethod.toUpperCase(Locale.ROOT));

        if (authcRequired) {
            return super.isAccessAllowed(request, response, mappedValue);
        } else {
            return true;
        }
    }

    private Set<String> httpMethodsFromOptions(String[] options) {
        Set<String> methods = new HashSet<>();

        if (options != null) {
            for (String option : options) {
                // to be backwards compatible with 1.3, we can ONLY check for known args
                // ideally we would just validate HTTP methods, but someone could already be using this for webdav
                if (!option.equalsIgnoreCase(PERMISSIVE)) {
                    methods.add(option.toUpperCase(Locale.ROOT));
                }
            }
        }
        return methods;
    }

    /**
     * Processes unauthenticated requests. It handles the two-stage request/challenge authentication protocol.
     *
     * @param request  incoming ServletRequest
     * @param response outgoing ServletResponse
     * @return true if the request should be processed; false if the request should not continue to be processed
     */
    @Override
    protected boolean onAccessDenied(ServletRequest request, ServletResponse response) throws Exception {
        //false by default or we wouldn't be in this method
        boolean loggedIn = false;
        if (isLoginAttempt(request, response)) {
            loggedIn = executeLogin(request, response);
        }
        if (!loggedIn) {
            sendChallenge(request, response);
        }
        return loggedIn;
    }

    /**
     * Determines whether the incoming request is an attempt to log in.
     * <p/>
     * The default implementation gets the value of the request's
     * {@link #AUTHORIZATION_HEADER AUTHORIZATION_HEADER}, and if it is not <code>null</code>, delegates
     * to {@link #isLoginAttempt(String) isLoginAttempt(authzHeaderValue)}. If the header is <code>null</code>,
     * <code>false</code> is returned.
     *
     * @param request  incoming ServletRequest
     * @param response outgoing ServletResponse
     * @return true if the incoming request is an attempt to log in based, false otherwise
     */
    protected boolean isLoginAttempt(ServletRequest request, ServletResponse response) {
        String authzHeader = getAuthzHeader(request);
        return authzHeader != null && isLoginAttempt(authzHeader);
    }

    /**
     * Delegates to {@link #isLoginAttempt(ServletRequest, ServletResponse) isLoginAttempt}.
     */
    @Override
    protected final boolean isLoginRequest(ServletRequest request, ServletResponse response) {
        return this.isLoginAttempt(request, response);
    }

    /**
     * Returns the {@link #AUTHORIZATION_HEADER AUTHORIZATION_HEADER} from the specified ServletRequest.
     * <p/>
     * This implementation merely casts the request to an <code>HttpServletRequest</code> and returns the header:
     * <p/>
     * <code>HttpServletRequest httpRequest = {@link WebUtils#toHttp(ServletRequest) toHttp(request)};<br/>
     * return httpRequest.getHeader({@link #AUTHORIZATION_HEADER AUTHORIZATION_HEADER});</code>
     *
     * @param request the incoming <code>ServletRequest</code>
     * @return the <code>Authorization</code> header's value.
     */
    protected String getAuthzHeader(ServletRequest request) {
        HttpServletRequest httpRequest = WebUtils.toHttp(request);
        return httpRequest.getHeader(AUTHORIZATION_HEADER);
    }

    /**
     * Default implementation that returns {@code true} if any configured {@link HttpAuthenticationScheme}
     * {@link HttpAuthenticationScheme#supports(String) supports} the specified {@code authzHeader},
     * {@code false} otherwise.
     *
     * @param authzHeader the 'Authorization' header value (guaranteed to be non-null if the
     *                    {@link #isLoginAttempt(ServletRequest, ServletResponse)} method is not overridden).
     * @return {@code true} if any configured scheme supports the header value.
     */
    protected boolean isLoginAttempt(String authzHeader) {
        return AuthorizationHeader.parse(authzHeader)
                .filter(header -> schemes.isEmpty()
                        ? header.scheme().equalsIgnoreCase(getAuthzScheme())
                        : findScheme(header.scheme()).isPresent())
                .isPresent();
    }

    private Optional<HttpAuthenticationScheme> findScheme(String schemeName) {
        return schemes.stream()
                .filter(scheme -> scheme.getName().equalsIgnoreCase(schemeName))
                .findFirst();
    }

    /**
     * Builds the challenge for authorization by setting a HTTP <code>401</code> (Unauthorized) status as well as the
     * response's {@link #AUTHENTICATE_HEADER AUTHENTICATE_HEADER}.
     *
     * @param request  incoming ServletRequest, ignored by this implementation
     * @param response outgoing ServletResponse
     * @return false - this sends the challenge to be sent back
     */
    protected boolean sendChallenge(ServletRequest request, ServletResponse response) {
        LOGGER.debug("Authentication required: sending 401 Authentication challenge response.");

        HttpServletResponse httpResponse = WebUtils.toHttp(response);
        httpResponse.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        String appName = getApplicationName();
        if (schemes.isEmpty()) {
            httpResponse.addHeader(AUTHENTICATE_HEADER, getAuthcScheme() + " realm=\"" + appName + "\"");
        } else {
            schemes.stream()
                    .map(scheme -> scheme.getChallengeHeaderValue(appName))
                    .forEach(header -> httpResponse.addHeader(AUTHENTICATE_HEADER, header));
        }
        return false;
    }

    /**
     * Creates an AuthenticationToken for use during login attempt with the provided credentials in the http header.
     *
     * @param request  incoming ServletRequest
     * @param response outgoing ServletResponse
     * @return the AuthenticationToken used to execute the login attempt
     */
    @Override
    protected AuthenticationToken createToken(ServletRequest request, ServletResponse response) {
        String authorizationHeader = getAuthzHeader(request);
        if (!schemes.isEmpty()) {
            boolean rememberMe = isRememberMe(request);
            String host = getHost(request);
            return AuthorizationHeader.parse(authorizationHeader)
                    .flatMap(header -> findScheme(header.scheme())
                            .map(scheme -> scheme.createToken(header.credentials(), rememberMe, host)))
                    .orElseGet(() -> schemes.get(0).createToken("", rememberMe, host));
        }

        if (authorizationHeader == null || authorizationHeader.isEmpty()) {
            return createToken("", "", request, response);
        }

        LOGGER.debug("Attempting to execute login with auth header");

        String[] prinCred = getPrincipalsAndCredentials(authorizationHeader, request);
        if (prinCred == null || prinCred.length < 2) {
            String username = prinCred == null || prinCred.length == 0 ? "" : prinCred[0];
            return createToken(username, "", request, response);
        }
        return createToken(prinCred[0], prinCred[1], request, response);
    }

    /**
     * Returns the username obtained from the
     * {@link #getAuthzHeader(ServletRequest) authorizationHeader}.
     * <p/>
     * Once the {@code authzHeader} is trimmed and split in two on the first run of whitespace,
     * the resulting split tokens are translated into the username/password pair by the
     * {@link #getPrincipalsAndCredentials(String, String) getPrincipalsAndCredentials(scheme,encoded)} method.
     *
     * @param authorizationHeader the authorization header obtained from the request.
     * @param request             the incoming ServletRequest
     * @return the username (index 0)/password pair (index 1) submitted by the user for the given header value and request.
     * @see #getAuthzHeader(ServletRequest)
     */
    protected String[] getPrincipalsAndCredentials(String authorizationHeader, ServletRequest request) {
        return AuthorizationHeader.parse(authorizationHeader)
                .filter(header -> !header.credentials().isEmpty())
                .map(header -> getPrincipalsAndCredentials(header.scheme(), header.credentials()))
                .orElse(null);
    }

    /**
     * Returns a String[] containing credential parts parsed from the "Authorization" header.
     *
     * @param scheme the {@link #getAuthcScheme() authcScheme} found in the request
     *               {@link #getAuthzHeader(ServletRequest) authzHeader}.  It is ignored by this implementation,
     *               but available to overriding implementations should they find it useful.
     * @param value  the raw string value from the "Authorization" header.
     */
    protected String[] getPrincipalsAndCredentials(String scheme, String value) {
        return BasicHttpAuthenticationScheme.decode(value)
                .map(c -> new String[] {c.username(), c.password()})
                .orElse(null);
    }

    private record AuthorizationHeader(String scheme, String credentials) {
        static Optional<AuthorizationHeader> parse(String header) {
            if (header == null || header.isBlank()) {
                return Optional.empty();
            }
            String[] parts = header.trim().split("\\s+", 2);
            return Optional.of(new AuthorizationHeader(parts[0], parts.length > 1 ? parts[1] : ""));
        }
    }
}
