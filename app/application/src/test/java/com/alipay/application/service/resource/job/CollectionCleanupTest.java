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
package com.alipay.application.service.resource.job;

import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.mapper.CloudResourceInstanceMapper;
import com.alipay.dao.mapper.CollectorRecordMapper;
import com.alipay.dao.po.CloudAccountPO;
import com.alipay.dao.po.CollectorRecordPO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Date;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CollectionCleanupTest {
    @Mock CloudAccountMapper accounts;
    @Mock CollectorRecordMapper records;
    @Mock CloudResourceInstanceMapper resources;
    @InjectMocks ClearJobImpl cleanup;

    @Test
    void delayedCleanupOnlyRunsForTheLatestFinishedRecord() {
        CloudAccountPO account = new CloudAccountPO();
        when(accounts.lockEligibleTaskAccount("account", "AWS", null)).thenReturn(account);
        CollectorRecordPO latest = new CollectorRecordPO();
        latest.setId(8L);
        when(records.lockLatestForAccount("account", "AWS")).thenReturn(latest);
        assertFalse(cleanup.commitDeleteResourceByCloudAccount("account", "AWS", 7L));
        assertFalse(cleanup.commitDeleteResourceByCloudAccount("account", "AWS", 8L));
        verifyNoInteractions(resources);
        latest.setEndTime(new Date());
        assertTrue(cleanup.commitDeleteResourceByCloudAccount("account", "AWS", 8L));
        InOrder order = inOrder(accounts, records, resources);
        order.verify(accounts).lockEligibleTaskAccount("account", "AWS", null);
        order.verify(records).lockLatestForAccount("account", "AWS");
        order.verify(resources).findPreDeletedDataIdList("account", "AWS", 2);
    }
}
