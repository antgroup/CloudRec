/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.alipay.application.service.system;

import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.po.CloudAccountPO;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OpenApiAccountListTest {

    @Mock
    private CloudAccountMapper accounts;

    @InjectMocks
    private OpenApiService service;

    @Test
    void listsAccountMetadataWithoutCloudOrProxyCredentials() {
        CloudAccountPO account = new CloudAccountPO();
        account.setCloudAccountId("example-account");
        account.setPlatform("example-platform");
        account.setEnableInverseSelection(0);
        account.setProxyConfig("{\"password\":\"example-proxy-password\"}");
        account.setCredentialsJson("{\"secretKey\":\"example-cloud-secret\"}");
        when(accounts.findList(any())).thenReturn(List.of(account));

        JsonNode response = new ObjectMapper().valueToTree(service.queryCloudAccountList(account.getPlatform()));
        JsonNode item = response.at("/content/0");
        assertEquals(account.getCloudAccountId(), item.path("cloudAccountId").asText());
        assertEquals(account.getPlatform(), item.path("platform").asText());
        assertFalse(item.hasNonNull("proxyConfig"));
        assertFalse(item.hasNonNull("credentialMap"));
        assertFalse(item.hasNonNull("credentialsJson"));
    }
}
