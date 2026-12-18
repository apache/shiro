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
package org.apache.shiro.mgt;

import org.apache.shiro.authc.AuthenticationException;
import org.apache.shiro.authc.AuthenticationInfo;
import org.apache.shiro.authc.AuthenticationToken;
import org.apache.shiro.authc.RememberMeAuthenticationToken;
import org.apache.shiro.crypto.cipher.AesCipherService;
import org.apache.shiro.crypto.cipher.ByteSourceBroker;
import org.apache.shiro.crypto.cipher.CipherService;
import org.apache.shiro.lang.io.ClassResolvingObjectInputStream;
import org.apache.shiro.lang.io.DefaultSerializer;
import org.apache.shiro.lang.io.Serializer;
import org.apache.shiro.lang.util.ByteSource;
import org.apache.shiro.lang.util.ByteUtils;
import org.apache.shiro.lang.util.ClassUtils.ClassLoaderAccessor;
import org.apache.shiro.lang.util.ClassUtils.ExceptionIgnoringAccessor;
import org.apache.shiro.lang.util.StringUtils;
import org.apache.shiro.subject.PrincipalCollection;
import org.apache.shiro.subject.Subject;
import org.apache.shiro.subject.SubjectContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.util.function.Supplier;

/**
 * Abstract implementation of the {@code RememberMeManager} interface that handles
 * {@link #setSerializer(Serializer)  serialization} and
 * {@link #setCipherService encryption} of the remembered user identity.
 * <p/>
 * The remembered identity storage location and details are left to subclasses.
 * <h2>Default encryption key</h2>
 * This implementation uses an {@link AesCipherService AesCipherService} for strong encryption by default.  It also
 * uses a default generated symmetric key to both encrypt and decrypt data.  As AES is a symmetric cipher, the same
 * {@code key} is used to both encrypt and decrypt data, BUT NOTE:
 * <p/>
 * Because Shiro is an open-source project, if anyone knew that you were using Shiro's default
 * {@code key}, they could download/view the source, and with enough effort, reconstruct the {@code key}
 * and decode encrypted data at will.
 * <p/>
 * Of course, this key is only really used to encrypt the remembered {@code PrincipalCollection} which is typically
 * a user id or username.  So if you do not consider that sensitive information, and you think the default key still
 * makes things 'sufficiently difficult', then you can ignore this issue.
 * <p/>
 * However, if you do feel this constitutes sensitive information, it is recommended that you provide your own
 * {@code key} via the {@link #setCipherKey setCipherKey} method to a key known only to your application,
 * guaranteeing that no third party can decrypt your data.  You can generate your own key by calling the
 * {@code CipherService}'s {@link AesCipherService#generateNewKey() generateNewKey} method
 * and using that result as the {@link #setCipherKey cipherKey} configuration attribute.
 *
 * @since 0.9
 */
@SuppressWarnings("checkstyle:MethodCount")
public abstract class AbstractRememberMeManager implements RememberMeManager {
    public record RememberedIdentity(PrincipalCollection principals, Instant creationTime) implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;
    }

    /**
     * private inner log instance.
     */
    private static final Logger LOGGER = LoggerFactory.getLogger(AbstractRememberMeManager.class);

    private static final ClassLoaderAccessor ADDITIONAL_CL_ACCESSOR = new ExceptionIgnoringAccessor() {
        @Override
        protected ClassLoader doGetClassLoader() {
            return AbstractRememberMeManager.class.getClassLoader();
        }
    };

    /**
     * Default <a href="https://openjdk.org/jeps/290">JEP-290</a> filter pattern applied to the
     * {@link #getSerializer() serializer}'s {@code ObjectInputStream} when deserializing the RememberMe cookie
     * payload, an untrusted, client-supplied value (see {@link #getRememberedPrincipals(SubjectContext)}).
     * <p/>
     * This default is deliberately a <em>resource-limit-only</em> filter: it bounds the object graph depth,
     * array size, back-reference count, and total stream size that {@code readObject()} will process, but it
     * does not restrict <em>which</em> classes may be deserialized. It is intended as defense-in-depth against
     * oversized or deeply nested (denial-of-service shaped) payloads reaching this deserialization sink. It is
     * <em>not</em> protection against remote-code-execution gadget chains: typical serialization gadget chains
     * (for example the Apache Commons Collections family) are shallow and small, so they stay well within these
     * limits and are <em>not</em> rejected by them. Stopping such chains requires a class-based allow-list,
     * which cannot be a safe default here because principal types are entirely application-defined (custom
     * {@code Serializable} principal classes are common) and a default allow-list would break existing
     * deployments. Applications that need that stronger, class-based defense can opt in by setting
     * {@link #setAllowedPrincipalClasses(String)} to their application principal classes. Shiro will then
     * build a filter that combines these resource limits with the classes it writes itself, JDK serialization
     * plumbing and common principal value types, and rejects all other classes. Without that property nothing
     * changes. The depth limit is set generously (well above the depth of realistic principal object graphs)
     * so that well-formed principal data is not rejected.
     *
     * @since 3.0.1
     */
    private static final String DEFAULT_OBJECT_INPUT_FILTER_PATTERN =
            "maxdepth=30;maxarray=100000;maxrefs=10000;maxbytes=10000000";

    /**
     * Default {@link ObjectInputFilter} instance built from {@link #DEFAULT_OBJECT_INPUT_FILTER_PATTERN}.
     *
     * @since 3.0.1
     */
    private static final ObjectInputFilter DEFAULT_OBJECT_INPUT_FILTER =
            new RejectionLoggingObjectInputFilter(ObjectInputFilter.Config.createFilter(DEFAULT_OBJECT_INPUT_FILTER_PATTERN));

    /**
     * Default serializer used for converting PrincipalCollection instances to/from byte arrays
     */
    private final Serializer<RememberedIdentity> defaultSerializer = new DefaultSerializer<>() {
        @Override
        protected ObjectInputStream createObjectInputStream(InputStream inputStream) throws IOException {
            return new ClassResolvingObjectInputStream(inputStream, ADDITIONAL_CL_ACCESSOR);
        }
    };

    /**
     * Serializer currently in use for converting PrincipalCollection instances to/from byte arrays
     */
    private Serializer<RememberedIdentity> serializer = defaultSerializer;

    /**
     * Application principal classes that opt in to the class allow-list, comma-separated.
     */
    private String allowedPrincipalClasses;

    /**
     * The filter currently installed on {@link #defaultSerializer} by this manager; used to detect whether an
     * application replaced it.
     */
    private ObjectInputFilter defaultObjectInputFilter = DEFAULT_OBJECT_INPUT_FILTER;

    /**
     * Cipher to use for encrypting/decrypting serialized byte arrays for added security
     */
    private CipherService cipherService = new AesCipherService();

    /**
     * Cipher encryption key to use with the Cipher when encrypting data
     */
    private byte[] encryptionCipherKey;

    /**
     * Cipher decryption key to use with the Cipher when decrypting data
     */
    private byte[] decryptionCipherKey;

    /**
     * Default constructor that initializes a {@link DefaultSerializer} as the {@link #getSerializer() serializer} and
     * an {@link AesCipherService} as the {@link #getCipherService() cipherService}.
     * <p/>
     * As defense-in-depth against the {@link #getRememberedPrincipals(SubjectContext)} deserialization path
     * operating on untrusted, client-supplied input, the default serializer is also pre-configured with a
     * <a href="https://openjdk.org/jeps/290">JEP-290</a> {@link ObjectInputFilter} that enforces the resource
     * limits described above. Setting {@link #setAllowedPrincipalClasses(String)} to a non-empty value also
     * enables a class allow-list on it.
     */
    public AbstractRememberMeManager() {
        setCipherKey(((AesCipherService) cipherService).generateNewKey().getEncoded());
        defaultSerializer.setObjectInputFilter(defaultObjectInputFilter);
    }

    /**
     * Constructor. Pass keySupplier that supplies encryption key
     *
     * @param keySupplier
     * @since 2.0
     */
    public AbstractRememberMeManager(Supplier<byte[]> keySupplier) {
        this();
        setCipherKey(keySupplier.get());
    }

    /**
     * Returns the {@code Serializer} used to serialize and deserialize {@link PrincipalCollection} instances for
     * persistent remember me storage.
     * <p/>
     * Unless overridden by the {@link #setSerializer} method, the default instance is a
     * {@link org.apache.shiro.lang.io.DefaultSerializer} pre-configured with a
     * <a href="https://openjdk.org/jeps/290">JEP-290</a> {@link ObjectInputFilter} that enforces the resource
     * limits described at {@link #DEFAULT_OBJECT_INPUT_FILTER_PATTERN}. By default it does not restrict classes.
     * Setting {@link #setAllowedPrincipalClasses(String)} to a non-empty value switches the default filter to a
     * class allow-list of the types Shiro serializes, JDK serialization plumbing and common principal value types,
     * plus the configured application classes, while keeping the resource limits.
     * <p/>
     * Setting a filter directly through {@link Serializer#setObjectInputFilter(ObjectInputFilter)} replaces the
     * default filter; the replacement then needs to keep the resource limits and the classes Shiro itself
     * serializes. Once the default filter has been replaced this way (including with {@code null}),
     * {@link #setAllowedPrincipalClasses(String)} does not override it. A {@link Serializer} supplied with
     * {@link #setSerializer(Serializer)} is used as configured.
     *
     * @return the {@code Serializer} used to serialize and deserialize {@link PrincipalCollection} instances for
     * persistent remember me storage.
     */
    public Serializer<RememberedIdentity> getSerializer() {
        return serializer;
    }

    /**
     * Sets the {@code Serializer} used to serialize and deserialize {@link PrincipalCollection} instances for
     * persistent remember me storage.
     * <p/>
     * Unless overridden by this method, the default instance is a {@link DefaultSerializer}.
     *
     * @param serializer the {@code Serializer} used to serialize and deserialize {@link PrincipalCollection} instances
     *                   for persistent remember me storage.
     */
    public void setSerializer(Serializer<RememberedIdentity> serializer) {
        this.serializer = serializer;
    }

    /**
     * Returns the application principal classes configured to enable the class allow-list on the default RememberMe
     * deserialization filter, or {@code null} if not set.
     * <p/>
     * The value reflects the last configured property, but it may not be in effect if an application replaced
     * the default filter; see {@link #setAllowedPrincipalClasses(String)}.
     *
     * @return comma-separated fully-qualified class names, or {@code null} if not set
     * @since 3.1.0
     */
    public String getAllowedPrincipalClasses() {
        return allowedPrincipalClasses;
    }

    /**
     * Enables the class allow-list on the default RememberMe deserialization filter and adds the given application
     * principal classes to it.
     * <p/>
     * When this property is {@code null} or empty (or contains no class names), the default filter stays
     * resource-limit-only, exactly as it is without this property. When it is non-empty, the default filter allows
     * the classes Shiro itself serializes, JDK serialization plumbing, common principal value types and the
     * comma-separated fully-qualified class names given here, keeps the resource limits and rejects all other
     * classes. If a principal, or any other class in the serialized graph (including serializable superclasses and
     * referenced objects), is an application class, list its fully-qualified name here, for example:
     * <pre>
     * securityManager.rememberMeManager.allowedPrincipalClasses = com.example.MyPrincipal
     * </pre>
     * Entries are trimmed and empty entries are ignored. Arrays are matched by their element type, so list the
     * element type when an application class uses an array field (for example {@code byte} for a {@code byte[]}).
     * <p/>
     * This property rebuilds the filter that this manager installed on its default
     * {@link org.apache.shiro.lang.io.DefaultSerializer}. If that filter has been replaced directly through
     * {@link Serializer#setObjectInputFilter(ObjectInputFilter)} (including with {@code null}), the replacement
     * is left alone and this property does not override it; {@link #getAllowedPrincipalClasses()} still returns
     * the configured value. Changing the active serializer via {@link #setSerializer(Serializer)} does not
     * affect this: the default serializer's filter is kept up to date for when it is used again. This is a
     * startup-time configuration property.
     *
     * @param allowedPrincipalClasses comma-separated fully-qualified class names, or {@code null}/empty to keep the
     *                                resource-limit-only default
     * @since 3.1.0
     */
    public void setAllowedPrincipalClasses(String allowedPrincipalClasses) {
        this.allowedPrincipalClasses = allowedPrincipalClasses;
        if (defaultSerializer.getObjectInputFilter() == defaultObjectInputFilter) {
            defaultObjectInputFilter = createDefaultObjectInputFilter();
            defaultSerializer.setObjectInputFilter(defaultObjectInputFilter);
        }
    }

    /**
     * Returns the {@code CipherService} to use for encrypting and decrypting serialized identity data to prevent easy
     * inspection of Subject identity data.
     * <p/>
     * Unless overridden by the {@link #setCipherService} method, the default instance is an {@link AesCipherService}.
     *
     * @return the {@code Cipher} to use for encrypting and decrypting serialized identity data to prevent easy
     * inspection of Subject identity data
     */
    public CipherService getCipherService() {
        return cipherService;
    }

    /**
     * Sets the {@code CipherService} to use for encrypting and decrypting serialized identity data to prevent easy
     * inspection of Subject identity data.
     * <p/>
     * If the CipherService is a symmetric CipherService (using the same key for both encryption and decryption), you
     * should set your key via the {@link #setCipherKey(byte[])} method.
     * <p/>
     * If the CipherService is an asymmetric CipherService (different keys for encryption and decryption, such as
     * public/private key pairs), you should set your encryption and decryption key via the respective
     * {@link #setEncryptionCipherKey(byte[])} and {@link #setDecryptionCipherKey(byte[])} methods.
     * <p/>
     * <b>N.B.</b> Unless overridden by this method, the default CipherService instance is an
     * {@link AesCipherService}.  This {@code RememberMeManager} implementation already has a configured symmetric key
     * to use for encryption and decryption, but it is recommended to provide your own for added security.  See the
     * class-level JavaDoc for more information and why it might be good to provide your own.
     *
     * @param cipherService the {@code CipherService} to use for encrypting and decrypting serialized identity data to
     *                      prevent easy inspection of Subject identity data.
     */
    public void setCipherService(CipherService cipherService) {
        this.cipherService = cipherService;
    }

    /**
     * Returns the cipher key to use for encryption operations.
     *
     * @return the cipher key to use for encryption operations.
     * @see #setCipherService for a description of the various {@code get/set*Key} methods.
     */
    public byte[] getEncryptionCipherKey() {
        return encryptionCipherKey;
    }

    /**
     * Sets the encryption key to use for encryption operations.
     *
     * @param encryptionCipherKey the encryption key to use for encryption operations.
     * @see #setCipherService for a description of the various {@code get/set*Key} methods.
     */
    public void setEncryptionCipherKey(byte[] encryptionCipherKey) {
        this.encryptionCipherKey = encryptionCipherKey;
    }

    /**
     * Returns the decryption cipher key to use for decryption operations.
     *
     * @return the cipher key to use for decryption operations.
     * @see #setCipherService for a description of the various {@code get/set*Key} methods.
     */
    public byte[] getDecryptionCipherKey() {
        return decryptionCipherKey;
    }

    /**
     * Sets the decryption key to use for decryption operations.
     *
     * @param decryptionCipherKey the decryption key to use for decryption operations.
     * @see #setCipherService for a description of the various {@code get/set*Key} methods.
     */
    public void setDecryptionCipherKey(byte[] decryptionCipherKey) {
        this.decryptionCipherKey = decryptionCipherKey;
    }

    /**
     * Convenience method that returns the cipher key to use for <em>both</em> encryption and decryption.
     * <p/>
     * <b>N.B.</b> This method can only be called if the underlying {@link #getCipherService() cipherService} is a symmetric
     * CipherService which by definition uses the same key for both encryption and decryption.  If using an asymmetric
     * CipherService public/private key pair, you cannot use this method, and should instead use the
     * {@link #getEncryptionCipherKey()} and {@link #getDecryptionCipherKey()} methods individually.
     * <p/>
     * The default {@link AesCipherService} instance is a symmetric cipher service, so this method can be used if you are
     * using the default.
     *
     * @return the symmetric cipher key used for both encryption and decryption.
     */
    public byte[] getCipherKey() {
        //Since this method should only be used with symmetric ciphers
        //(where the enc and dec keys are the same), either is fine, just return one of them:
        return getEncryptionCipherKey();
    }

    /**
     * Convenience method that sets the cipher key to use for <em>both</em> encryption and decryption.
     * <p/>
     * <b>N.B.</b> This method can only be called if the underlying {@link #getCipherService() cipherService} is a
     * symmetric CipherService?which by definition uses the same key for both encryption and decryption.  If using an
     * asymmetric CipherService?(such as a public/private key pair), you cannot use this method, and should instead use
     * the {@link #setEncryptionCipherKey(byte[])} and {@link #setDecryptionCipherKey(byte[])} methods individually.
     * <p/>
     * The default {@link AesCipherService} instance is a symmetric CipherService, so this method can be used if you
     * are using the default.
     *
     * @param cipherKey the symmetric cipher key to use for both encryption and decryption.
     */
    public void setCipherKey(byte[] cipherKey) {
        //Since this method should only be used in symmetric ciphers
        //(where the enc and dec keys are the same), set it on both:
        setEncryptionCipherKey(cipherKey);
        setDecryptionCipherKey(cipherKey);
    }

    /**
     * Forgets (removes) any remembered identity data for the specified {@link Subject} instance.
     *
     * @param subject the subject instance for which identity data should be forgotten from the underlying persistence
     *                mechanism.
     */
    protected abstract void forgetIdentity(Subject subject);

    /**
     * Determines whether or not remember me services should be performed for the specified token.  This method returns
     * {@code true} iff:
     * <ol>
     * <li>The token is not {@code null} and</li>
     * <li>The token is an {@code instanceof} {@link RememberMeAuthenticationToken} and</li>
     * <li>{@code token}.{@link org.apache.shiro.authc.RememberMeAuthenticationToken#isRememberMe() isRememberMe()} is
     * {@code true}</li>
     * </ol>
     *
     * @param token the authentication token submitted during the successful authentication attempt.
     * @return true if remember me services should be performed as a result of the successful authentication attempt.
     */
    protected boolean isRememberMe(AuthenticationToken token) {
        return token instanceof RememberMeAuthenticationToken rmat && rmat.isRememberMe();
    }

    /**
     * Reacts to the successful login attempt by first always {@link #forgetIdentity(Subject) forgetting} any previously
     * stored identity.  Then if the {@code token}
     * {@link #isRememberMe(org.apache.shiro.authc.AuthenticationToken) is a RememberMe} token, the associated identity
     * will be {@link #rememberIdentity(org.apache.shiro.subject.Subject, org.apache.shiro.authc.AuthenticationToken,
     * org.apache.shiro.authc.AuthenticationInfo) remembered}
     * for later retrieval during a new user session.
     *
     * @param subject the subject for which the principals are being remembered.
     * @param token   the token that resulted in a successful authentication attempt.
     * @param info    the authentication info resulting from the successful authentication attempt.
     */
    @Override
    public void onSuccessfulLogin(Subject subject, AuthenticationToken token, AuthenticationInfo info) {
        //always clear any previous identity:
        forgetIdentity(subject);

        //now save the new identity:
        if (isRememberMe(token)) {
            rememberIdentity(subject, token, info);
        } else {
            if (LOGGER.isDebugEnabled()) {
                LOGGER.debug("AuthenticationToken did not indicate RememberMe is requested.  "
                        + "RememberMe functionality will not be executed for corresponding account.");
            }
        }
    }

    /**
     * Remembers a subject-unique identity for retrieval later.  This implementation first
     * {@link #getIdentityToRemember resolves} the exact
     * {@link PrincipalCollection principals} to remember.  It then remembers the principals by calling
     * {@link #rememberIdentity(org.apache.shiro.subject.Subject, org.apache.shiro.subject.PrincipalCollection)}.
     * <p/>
     * This implementation ignores the {@link AuthenticationToken} argument, but it is available to subclasses if
     * necessary for custom logic.
     *
     * @param subject   the subject for which the principals are being remembered.
     * @param token     the token that resulted in a successful authentication attempt.
     * @param authcInfo the authentication info resulting from the successful authentication attempt.
     */
    public void rememberIdentity(Subject subject, AuthenticationToken token, AuthenticationInfo authcInfo) {
        PrincipalCollection principals = getIdentityToRemember(subject, authcInfo);
        rememberIdentity(subject, principals);
    }

    /**
     * Returns {@code info}.{@link org.apache.shiro.authc.AuthenticationInfo#getPrincipals() getPrincipals()} and
     * ignores the {@link Subject} argument.
     *
     * @param subject the subject for which the principals are being remembered.
     * @param info    the authentication info resulting from the successful authentication attempt.
     * @return the {@code PrincipalCollection} to remember.
     */
    protected PrincipalCollection getIdentityToRemember(Subject subject, AuthenticationInfo info) {
        return info.getPrincipals();
    }

    /**
     * Remembers the specified account principals by first
     * {@link #convertPrincipalsToBytes(org.apache.shiro.subject.PrincipalCollection) converting} them to a byte
     * array and then {@link #rememberSerializedIdentity(org.apache.shiro.subject.Subject, byte[]) remembers} that
     * byte array.
     *
     * @param subject           the subject for which the principals are being remembered.
     * @param accountPrincipals the principals to remember for retrieval later.
     */
    protected void rememberIdentity(Subject subject, PrincipalCollection accountPrincipals) {
        byte[] bytes = convertPrincipalsToBytes(accountPrincipals);
        rememberSerializedIdentity(subject, bytes);
    }

    /**
     * Converts the given principal collection the byte array that will be persisted to be 'remembered' later.
     * <p/>
     * This implementation first {@link #serialize(RememberedIdentity) serializes} the
     * principals to a byte array and then {@link #encrypt(byte[]) encrypts} that byte array.
     *
     * @param principals the {@code PrincipalCollection} to convert to a byte array
     * @return the representative byte array to be persisted for remember me functionality.
     */
    protected byte[] convertPrincipalsToBytes(PrincipalCollection principals) {
        byte[] bytes = serialize(new RememberedIdentity(principals, now()));
        if (getCipherService() != null) {
            bytes = encrypt(bytes);
        }
        return bytes;
    }

    /**
     * Persists the identity bytes to a persistent store for retrieval later via the
     * {@link #getRememberedSerializedIdentity(SubjectContext)} method.
     *
     * @param subject    the Subject for which the identity is being serialized.
     * @param serialized the serialized bytes to be persisted.
     */
    protected abstract void rememberSerializedIdentity(Subject subject, byte[] serialized);

    /**
     * Implements the interface method by first {@link #getRememberedSerializedIdentity(SubjectContext) acquiring}
     * the remembered serialized byte array.  Then it {@link #convertBytesToPrincipals(byte[], SubjectContext) converts}
     * them and returns the re-constituted {@link PrincipalCollection}.  If no remembered principals could be
     * obtained, {@code null} is returned.
     * <p/>
     * If any exceptions are thrown, the {@link #onRememberedPrincipalFailure(RuntimeException, SubjectContext)} method
     * is called to allow any necessary post-processing (such as immediately removing any previously remembered
     * values for safety).
     *
     * @param subjectContext the contextual data, usually provided by a {@link Subject.Builder} implementation, that
     *                       is being used to construct a {@link Subject} instance.
     * @return the remembered principals or {@code null} if none could be acquired.
     */
    @Override
    public PrincipalCollection getRememberedPrincipals(SubjectContext subjectContext) {
        PrincipalCollection principals = null;
        byte[] bytes = null;
        try {
            bytes = getRememberedSerializedIdentity(subjectContext);
            //SHIRO-138 - only call convertBytesToPrincipals if bytes exist:
            if (bytes != null && bytes.length > 0) {
                principals = convertBytesToPrincipals(bytes, subjectContext);
            }
        } catch (RuntimeException re) {
            principals = onRememberedPrincipalFailure(re, subjectContext);
        } finally {
            ByteUtils.wipe(bytes);
        }

        return principals;
    }

    /**
     * Based on the given subject context data, retrieves the previously persisted serialized identity, or
     * {@code null} if there is no available data.  The context map is usually populated by a {@link Subject.Builder}
     * implementation.  See the {@link SubjectFactory} class constants for Shiro's known map keys.
     *
     * @param subjectContext the contextual data, usually provided by a {@link Subject.Builder} implementation, that
     *                       is being used to construct a {@link Subject} instance.  To be used to assist with data
     *                       lookup.
     * @return the previously persisted serialized identity, or {@code null} if there is no available data for the
     * Subject.
     */
    protected abstract byte[] getRememberedSerializedIdentity(SubjectContext subjectContext);

    /**
     * If a {@link #getCipherService() cipherService} is available, it will be used to first decrypt the byte array.
     * Then the bytes are then {@link #deserialize(byte[]) deserialized} and then returned.
     *
     * @param bytes          the bytes to decrypt if necessary and then deserialize.
     * @param subjectContext the contextual data, usually provided by a {@link Subject.Builder} implementation, that
     *                       is being used to construct a {@link Subject} instance.
     * @return the deserialized and possibly decrypted principals
     */
    protected PrincipalCollection convertBytesToPrincipals(byte[] bytes, SubjectContext subjectContext) {
        if (getCipherService() != null) {
            bytes = decrypt(bytes);
        }
        RememberedIdentity remembered = deserialize(bytes);
        return checkExpiration(remembered);
    }

    /**
     * Checks the given remembered identity for expiration.  The default implementation does not perform any expiration
     * checks and simply returns the principals.  Subclasses can override this method to perform expiration checks based on the
     * {@code creationTime} property of the {@code RememberedIdentity}
     * @param remembered identity
     * @return PrincipalCollection
     */
    protected PrincipalCollection checkExpiration(RememberedIdentity remembered) {
        return remembered.principals();
    }

    /**
     * Returns the current time as an {@link Instant}.  Subclasses can override this method to provide a different time,
     * such as for testing
     * @return the current time as an {@link Instant}
     */
    protected Instant now() {
        return Instant.now();
    }

    /**
     * Called when an exception is thrown while trying to retrieve principals.  The default implementation logs a
     * warning message and forgets ('unremembers') the problem identity by calling
     * {@link #forgetIdentity(SubjectContext) forgetIdentity(context)} and then immediately re-throws the
     * exception to allow the calling component to react accordingly.
     * <p/>
     * This method implementation never returns an
     * object - it always rethrows, but can be overridden by subclasses for custom handling behavior.
     * <p/>
     * This most commonly would be called when an encryption key is updated and old principals are retrieved that have
     * been encrypted with the previous key.
     *
     * @param e       the exception that was thrown.
     * @param context the contextual data, usually provided by a {@link Subject.Builder} implementation, that
     *                is being used to construct a {@link Subject} instance.
     * @return nothing - the original {@code RuntimeException} is propagated in all cases.
     */
    protected PrincipalCollection onRememberedPrincipalFailure(RuntimeException e, SubjectContext context) {

        if (LOGGER.isWarnEnabled()) {
            String message = "There was a failure while trying to retrieve remembered principals.  This could be due to a "
                    + "configuration problem or corrupted principals.  This could also be due to a recently "
                    + "changed encryption key, if you are using a shiro.ini file, this property would be "
                    + "'securityManager.rememberMeManager.cipherKey'"
                    + "see: https://shiro.apache.org/web.html#Web-RememberMeServices. "
                    + "The remembered identity will be forgotten and not used for this request.";
            LOGGER.warn(message);
        }
        forgetIdentity(context);
        //propagate - security manager implementation will handle and warn appropriately
        throw e;
    }

    /**
     * Encrypts the byte array by using the configured {@link #getCipherService() cipherService}.
     *
     * @param serialized the serialized object byte array to be encrypted
     * @return an encrypted byte array returned by the configured {@link #getCipherService () cipher}.
     */
    protected byte[] encrypt(byte[] serialized) {
        byte[] value = serialized;
        CipherService cipherService = getCipherService();
        if (cipherService != null) {
            ByteSource byteSource = cipherService.encrypt(serialized, getEncryptionCipherKey());
            value = byteSource.getBytes();
        }
        return value;
    }

    /**
     * Decrypts the byte array using the configured {@link #getCipherService() cipherService}.
     *
     * @param encrypted the encrypted byte array to decrypt
     * @return the decrypted byte array returned by the configured {@link #getCipherService () cipher}.
     */
    protected byte[] decrypt(byte[] encrypted) {
        byte[] serialized = encrypted;
        CipherService cipherService = getCipherService();
        if (cipherService != null) {
            ByteSourceBroker broker = cipherService.decrypt(encrypted, getDecryptionCipherKey());
            serialized = broker.getClonedBytes();
        }
        return serialized;
    }

    /**
     * Serializes the given {@code principals} by serializing them to a byte array by using the
     * {@link #getSerializer() serializer}'s {@link Serializer#serialize(Object) serialize} method.
     *
     * @param principals the principal collection to serialize to a byte array
     * @return the serialized principal collection in the form of a byte array
     */
    protected byte[] serialize(RememberedIdentity principals) {
        return getSerializer().serialize(principals);
    }

    /**
     * Deserializes the given byte array by using the {@link #getSerializer() serializer}'s
     * {@link Serializer#deserialize deserialize} method.
     *
     * @param serializedIdentity the previously serialized {@code PrincipalCollection} as a byte array
     * @return the deserialized (reconstituted) {@code PrincipalCollection}
     */
    protected RememberedIdentity deserialize(byte[] serializedIdentity) {
        return getSerializer().deserialize(serializedIdentity);
    }

    /**
     * Reacts to a failed login by immediately {@link #forgetIdentity(org.apache.shiro.subject.Subject) forgetting} any
     * previously remembered identity.  This is an additional security feature to prevent any remnant identity data
     * from being retained in case the authentication attempt is not being executed by the expected user.
     *
     * @param subject the subject which executed the failed login attempt
     * @param token   the authentication token resulting in a failed login attempt - ignored by this implementation
     * @param ae      the exception thrown as a result of the failed login attempt - ignored by this implementation
     */
    @Override
    public void onFailedLogin(Subject subject, AuthenticationToken token, AuthenticationException ae) {
        forgetIdentity(subject);
    }

    /**
     * Reacts to a subject logging out of the application and immediately
     * {@link #forgetIdentity(org.apache.shiro.subject.Subject) forgets} any previously stored identity and returns.
     *
     * @param subject the subject logging out.
     */
    @Override
    public void onLogout(Subject subject) {
        forgetIdentity(subject);
    }

    private ObjectInputFilter createDefaultObjectInputFilter() {
        String[] applicationClasses = StringUtils.tokenizeToStringArray(allowedPrincipalClasses, ",");
        if (null == applicationClasses || 0 == applicationClasses.length) {
            return DEFAULT_OBJECT_INPUT_FILTER;
        }
        String allowedClassNames = String.join(";",
                "org.apache.shiro.mgt.AbstractRememberMeManager$RememberedIdentity",
                "org.apache.shiro.subject.ImmutablePrincipalCollection",
                "org.apache.shiro.subject.SimplePrincipalCollection",
                "java.lang.Boolean",
                "java.lang.Byte",
                "java.lang.Character",
                "java.lang.Double",
                "java.lang.Enum",
                "java.lang.Float",
                "java.lang.Integer",
                "java.lang.Long",
                "java.lang.Number",
                "java.lang.Object",
                "java.lang.Short",
                "java.lang.String",
                "java.time.Instant",
                // codespell:ignore-next-line Ser
                "java.time.Ser",
                "java.util.CollSer",
                "java.util.Collections$EmptyMap",
                "java.util.Collections$SingletonMap",
                "java.util.Collections$UnmodifiableCollection",
                "java.util.Collections$UnmodifiableMap",
                "java.util.Collections$UnmodifiableSet",
                "java.util.HashMap",
                "java.util.HashSet",
                "java.util.ImmutableCollections$Set12",
                "java.util.LinkedHashMap",
                "java.util.LinkedHashSet",
                "java.util.Map$Entry",
                "java.util.UUID");
        StringBuilder pattern = new StringBuilder(DEFAULT_OBJECT_INPUT_FILTER_PATTERN)
                .append(';')
                .append(allowedClassNames);
        for (String className : applicationClasses) {
            pattern.append(';').append(className);
        }
        pattern.append(";!*");
        return new RejectionLoggingObjectInputFilter(ObjectInputFilter.Config.createFilter(pattern.toString()));
    }

    /**
     * Wraps the default filter to log what was rejected, which helps applications configure
     * {@link #setAllowedPrincipalClasses(String)}.
     */
    private static final class RejectionLoggingObjectInputFilter implements ObjectInputFilter {

        private final ObjectInputFilter delegate;

        private RejectionLoggingObjectInputFilter(ObjectInputFilter delegate) {
            this.delegate = delegate;
        }

        @Override
        public ObjectInputFilter.Status checkInput(ObjectInputFilter.FilterInfo filterInfo) {
            ObjectInputFilter.Status status = delegate.checkInput(filterInfo);
            if (ObjectInputFilter.Status.REJECTED == status) {
                logRejection(filterInfo);
            }
            return status;
        }

        private void logRejection(ObjectInputFilter.FilterInfo filterInfo) {
            Class<?> serialClass = filterInfo.serialClass();
            LOGGER.warn("RememberMe cookie deserialization rejected {}. If this is an application principal type, "
                            + "add it to the 'allowedPrincipalClasses' property of the RememberMeManager; otherwise "
                            + "the payload may exceed the configured resource limits "
                            + "(array length {}, depth {}, references {}, stream bytes {}).",
                    null == serialClass ? "the payload" : "class '" + serialClass.getName() + "'",
                    filterInfo.arrayLength(), filterInfo.depth(), filterInfo.references(), filterInfo.streamBytes());
        }
    }
}
