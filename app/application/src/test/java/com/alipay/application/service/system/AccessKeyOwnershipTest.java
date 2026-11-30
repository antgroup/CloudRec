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

import com.alipay.common.exception.BizException;
import com.alipay.dao.context.UserInfoContext;
import com.alipay.dao.context.UserInfoDTO;
import com.alipay.dao.mapper.OpenApiAuthMapper;
import com.alipay.dao.po.OpenApiAuthPO;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AccessKeyOwnershipTest {
    @Mock OpenApiAuthMapper keys;
    @InjectMocks AccessKeyServiceImpl service;

    @BeforeEach
    void bindOwner() {
        UserInfoDTO owner = new UserInfoDTO();
        owner.setUid(7L);
        owner.setUserId("integration-owner");
        UserInfoContext.setCurrentUser(owner);
    }

    @AfterEach
    void clearOwner() {
        UserInfoContext.clear();
    }

    @Test
    void issuesIndependentSecretsAndBindsThemToTheActiveOwner() {
        when(keys.lockActiveOwner(7L)).thenReturn("integration-owner");
        when(keys.findByOwner(7L)).thenReturn(List.of());
        service.createAccessKey();
        service.createAccessKey();

        ArgumentCaptor<OpenApiAuthPO> issued = ArgumentCaptor.forClass(OpenApiAuthPO.class);
        verify(keys, times(2)).insertSelective(issued.capture());
        var first = issued.getAllValues().get(0);
        var second = issued.getAllValues().get(1);
        assertEquals(7L, first.getOwnerUid());
        assertEquals("integration-owner", first.getUserId());
        assertTrue(first.getSecretKey().matches("[0-9a-f]{64}"));
        assertNotEquals(first.getSecretKey(), second.getSecretKey());
    }

    @Test
    void personalKeyOperationsUseTheAuthenticatedOwnerId() {
        service.queryAccessKeyList();
        service.deleteAccessKey(42L);
        assertThrows(BizException.class, () -> service.remarkAccessKey(42L, "new label"));
        verify(keys).findByOwner(7L);
        verify(keys).deleteOwnedKey(42L, 7L);
        verify(keys).remarkOwnedKey(42L, 7L, "new label");
        verifyNoMoreInteractions(keys);
    }
}
