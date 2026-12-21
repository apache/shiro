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
package org.apache.shiro.crypto.hash.format

import org.junit.jupiter.api.Test

import static org.assertj.core.api.Assertions.assertThatThrownBy

/**
 * Unit tests for the {@link Shiro2CryptFormat} implementation.
 */
class Shiro2CryptFormatTest {

    @Test
    void testParseRejectsMissingAlgorithmOrInvalidPrefix() {
        def format = new Shiro2CryptFormat()
        def malformed = [
                '',
                'not-a-hash',
                '$shiro2$',
                '$shiro2$$rest'
        ]

        malformed.each { formatted ->
            assertThatThrownBy { format.parse(formatted) }
                    .describedAs("parsing '%s'", formatted)
                    .isInstanceOf(IllegalArgumentException.class)
        }
    }

}
