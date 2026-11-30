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

import com.alipay.application.service.system.domain.User;
import com.alipay.application.service.system.domain.enums.RoleNameType;
import com.alipay.application.service.system.domain.enums.Status;
import com.alipay.application.service.system.domain.repo.TenantRepository;
import com.alipay.application.service.system.utils.PortalSessionService;
import com.alipay.common.exception.BizException;
import com.alipay.dao.mapper.UserMapper;
import com.alipay.dao.po.UserPO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PortalAccountUpdateTest {
    @Mock private UserMapper userMapper;
    @Mock private TenantRepository tenants;
    @Mock private PortalSessionService sessions;
    @InjectMocks private UserServiceImpl users;

    @Test
    void refreshingUserInfoDoesNotWriteBackEarlierPrivileges() {
        User snapshot = new User();
        snapshot.setId(42L);
        snapshot.setRoleName(RoleNameType.admin);
        snapshot.setStatus(Status.valid);
        when(sessions.authenticate("session")).thenReturn(snapshot);

        users.queryUserInfo("session");

        UserPO update = writtenColumns();
        assertEquals(42L, update.getId());
        assertNotNull(update.getLastLoginTime());
        assertNull(update.getRoleName());
        assertNull(update.getStatus());
    }

    @Test
    void demotingAnAccountUpdatesOnlyItsRole() {
        when(userMapper.updateByPrimaryKeySelective(any())).thenReturn(1);
        users.changeUserRole(42L, RoleNameType.user.name());

        UserPO update = writtenColumns();
        assertEquals(42L, update.getId());
        assertEquals("user", update.getRoleName());
        assertNull(update.getStatus());
    }

    @Test
    void disablingAnAccountDoesNotRestoreEarlierPrivileges() {
        when(userMapper.updateByPrimaryKeySelective(any())).thenReturn(1);
        users.changeUserStatus(42L, Status.invalid.name());

        UserPO update = writtenColumns();
        assertEquals(42L, update.getId());
        assertEquals("invalid", update.getStatus());
        assertNull(update.getRoleName());
    }

    @Test
    void missingAccountCannotReportSuccessfulDemotion() {
        assertThrows(BizException.class,
                () -> users.changeUserRole(42L, RoleNameType.user.name()));
    }

    private UserPO writtenColumns() {
        ArgumentCaptor<UserPO> update = ArgumentCaptor.forClass(UserPO.class);
        verify(userMapper).updateByPrimaryKeySelective(update.capture());
        return update.getValue();
    }
}
