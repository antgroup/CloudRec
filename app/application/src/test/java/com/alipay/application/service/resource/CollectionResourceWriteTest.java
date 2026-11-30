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
package com.alipay.application.service.resource;

import com.alipay.application.share.request.resource.DataPushRequest;
import com.alipay.application.share.request.resource.ResourceInstance;
import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.mapper.CloudResourceInstanceMapper;
import com.alipay.dao.mapper.CollectorRecordMapper;
import com.alipay.dao.mapper.ResourceDetailConfigMapper;
import com.alipay.dao.po.CloudAccountPO;
import com.alipay.dao.po.CollectorRecordPO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Date;
import java.util.List;
import java.util.function.Consumer;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CollectionResourceWriteTest {
    @Mock private CloudAccountMapper accounts;
    @Mock private CollectorRecordMapper records;
    @Mock private CloudResourceInstanceMapper resources;
    @Mock private ResourceDetailConfigMapper configs;
    @Mock private TransactionTemplate transactions;
    @InjectMocks private SaveResourceServiceImpl service;

    @Test
    void acceptedBatchCanDrainUntilSupersededAndCannotOverwriteTheNextScan() {
        doAnswer(invocation -> {
            Consumer<TransactionStatus> work = invocation.getArgument(0);
            work.accept(mock(TransactionStatus.class));
            return null;
        }).when(transactions).executeWithoutResult(any());

        when(accounts.lockEligibleTaskAccount("account", "platform", null)).thenReturn(new CloudAccountPO());
        CollectorRecordPO accepted = new CollectorRecordPO();
        accepted.setId(10L);
        accepted.setPlatform("platform");
        accepted.setEndTime(new Date());
        CollectorRecordPO next = new CollectorRecordPO();
        next.setId(11L);
        next.setPlatform("platform");
        when(records.lockLatestForAccount("account", "platform")).thenReturn(accepted, next);

        DataPushRequest.Data batch = new DataPushRequest.Data();
        batch.setCloudAccountId("account");
        batch.setPlatform("platform");
        batch.setCollectRecordId(10L);
        batch.setResourceType("fixture");
        ResourceInstance resource = new ResourceInstance();
        resource.setResourceId("res");
        batch.setResourceInstancesAll(List.of(resource));
        service.saveOrUpdateData(batch);
        verify(resources).insertSelective(any());
        clearInvocations(resources);

        service.saveOrUpdateData(batch);
        verifyNoInteractions(resources);
    }
}
