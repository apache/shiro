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
package org.apache.shiro.config

import org.junit.jupiter.api.Test

import java.nio.charset.StandardCharsets

import static org.junit.jupiter.api.Assertions.assertEquals
import static org.junit.jupiter.api.Assertions.assertThrows
import static org.junit.jupiter.api.Assertions.assertTrue

class ConfigurationFormatsTest {

    private static InputStream stream(String text) {
        new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8))
    }

    @Test
    void treeIsConvertedToIni() {
        def ini = ConfigurationFormats.toIni([
                main : [
                        myRealm        : [class: 'com.foo.MyRealm', enabled: true, cacheManager: null],
                        securityManager: [sessionManager: [globalSessionTimeout: 1000], realms: ['$myRealm', '$other']]
                ],
                urls : ['/z/**': 'authc', '/index.html': ['authc', 'roles[admin]'], '/a/**': 'anon'],
                users: [:]
        ])

        assertEquals(['main', 'urls', 'users'], ini.sectionNames as List)
        assertEquals([
                'myRealm.class'                                      : 'com.foo.MyRealm',
                'myRealm.enabled'                                    : 'true',
                'myRealm.cacheManager'                               : 'null',
                'securityManager.sessionManager.globalSessionTimeout': '1000',
                'securityManager.realms'                             : '$myRealm, $other'
        ], ini.getSection('main') as Map)
        assertEquals(['/z/**', '/index.html', '/a/**'], ini.getSection('urls').keySet() as List)
        assertEquals('authc, roles[admin]', ini.getSectionProperty('urls', '/index.html'))
        assertThrows(ConfigurationException) { ConfigurationFormats.toIni([urls: ['/a': [b: 'c']]]) }
    }

    @Test
    void formatIsChosenByExtension() {
        TestConfigurationFormat.tree = [users: [admin: 'secret']]

        assertEquals('secret', ConfigurationFormats.load('classpath:conf/shiro.TREE', stream('ignored'))
                .getSectionProperty('users', 'admin'))
        ['classpath:shiro.ini', '/WEB-INF/shiro', 'file:/etc/conf.d/shiro.unknown'].each {
            assertEquals('pw', ConfigurationFormats.load(it, stream('[users]\nadmin = pw'))
                    .getSectionProperty('users', 'admin'))
        }
        assertEquals(['ini', 'tree', 'yaml', 'yml', 'toml', 'json', 'jsonc'] as Set, ConfigurationFormats.extensions())
    }

    @Test
    void unavailableFormatNamesItsLibrary() {
        def e = assertThrows(ConfigurationException) { ConfigurationFormats.load('shiro.missing', stream('')) }
        assertTrue(e.message.contains('org.example:missing-parser'))
    }
}
