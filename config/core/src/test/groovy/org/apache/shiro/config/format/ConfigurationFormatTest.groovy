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
package org.apache.shiro.config.format

import org.apache.shiro.config.ConfigurationException
import org.apache.shiro.config.Ini
import org.junit.jupiter.api.Test

import static org.junit.jupiter.api.Assertions.assertEquals
import static org.junit.jupiter.api.Assertions.assertThrows

class ConfigurationFormatTest {
    @Test
    void sameConfigurationAsIni() {
        def expected = Ini.fromResourcePath('classpath:formats/shiro.ini')

        ['yaml', 'toml', 'jsonc'].each { extension ->
            def actual = Ini.fromResourcePath("classpath:formats/shiro.$extension")

            assertEquals(expected, actual, extension)
            // equals does not compare order, and the order of urls decides which filter chain matches
            assertEquals(expected.sectionNames as List, actual.sectionNames as List, extension)
            expected.sections.each {
                assertEquals(it.keySet() as List, actual.getSection(it.name).keySet() as List, extension)
            }
        }
    }

    @Test
    void jsonIsStrictAndOnlyJsoncTakesComments() {
        def json = new JsonConfigurationFormat()
        def jsonc = new JsonConfigurationFormat.WithComments()
        def commented = '{"users": /* c */ {"admin": "secret"}} // c'

        assertEquals([users: [admin: 'secret']], json.parse(new StringReader('{"users": {"admin": "secret"}}')))
        assertEquals([users: [admin: 'secret']], jsonc.parse(new StringReader(commented)))
        assertEquals([:], jsonc.parse(new StringReader('// nothing here')))

        [commented, '{"users": {},}', '{"users": {}} {}', '["users"]'].each { text ->
            assertThrows(ConfigurationException, { json.parse(new StringReader(text)) }, text)
        }
        // a comment separates tokens, it does not join them into 1000
        assertThrows(ConfigurationException, { jsonc.parse(new StringReader('{"main": {"timeout": 1/* ms */000}}')) })
    }

    @Test
    void tomlKeepsDottedKeysInSourceOrder() {
        def toml = '''
            [main]
            securityManager.sessionManager.globalSessionTimeout = 1800000
            myRealm.class = "com.foo.MyRealm"
            securityManager.realms = "$myRealm"
            [main.cache]
            class = "com.foo.Cache"
            [users]
            john.doe = "secret"
        '''

        def tree = new TomlConfigurationFormat().parse(new StringReader(toml))

        def mainKeys = ['securityManager.sessionManager.globalSessionTimeout', 'myRealm.class',
                'securityManager.realms', 'cache.class']
        assertEquals(mainKeys, tree.main.keySet() as List)
        assertEquals(['john.doe': 'secret'], tree.users)
    }
}
