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
package com.alipay.application.service.collector;

import com.alipay.application.service.collector.domain.Agent;
import com.alipay.application.service.collector.domain.CollectRecordInfo;
import com.alipay.application.service.collector.domain.repo.AgentRepository;
import com.alipay.application.service.resource.SaveResourceService;
import com.alipay.application.service.resource.DelResourceService;
import com.alipay.application.service.common.utils.DBDistributedLockUtil;
import com.alipay.application.share.request.collector.ExitAgentRequest;
import com.alipay.application.share.request.collector.LogRequest;
import com.alipay.application.share.request.resource.DataPushRequest;
import com.alipay.application.share.vo.collector.AgentRegistryVO;
import com.alipay.application.share.vo.collector.Registry;
import com.alipay.common.exception.BizException;
import com.alipay.dao.mapper.AgentRegistryMapper;
import com.alipay.dao.mapper.AgentRegistryTokenMapper;
import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.mapper.CollectorLogMapper;
import com.alipay.dao.mapper.CollectorRecordMapper;
import com.alipay.dao.mapper.CollectorTaskMapper;
import com.alipay.dao.po.AgentRegistryPO;
import com.alipay.dao.po.AgentRegistryTokenPO;
import com.alipay.dao.po.CollectorRecordPO;
import com.alipay.dao.po.CollectorTaskPO;
import com.alipay.dao.po.CloudAccountPO;
import java.util.List;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Base64;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CollectorAuthorizationTest {
    private static final String SESSION = "cr-agent-test";
    private static final String ENROLLMENT = "cr-enroll-test";

    @Mock AgentRegistryMapper agents;
    @Mock AgentRegistryTokenMapper enrollments;
    @Mock AgentRepository devices;
    @Mock CollectorRecordMapper records;
    @Mock CollectorLogMapper logs;
    @Mock CollectorTaskMapper tasks;
    @Mock CloudAccountMapper accounts;
    @Mock SaveResourceService resources;
    @Mock DelResourceService deletions;
    @Mock DBDistributedLockUtil locks;
    @InjectMocks AgentServiceImpl service;

    private Registry registration(int keyByte) {
        byte[] key = new byte[32];
        key[0] = (byte) keyByte;
        Registry registry = new Registry();
        registry.setPlatform("AWS");
        registry.setRegistryValue(DigestUtils.sha256Hex(key));
        registry.setSecretKey(Base64.getEncoder().encodeToString(key));
        return registry;
    }

    private AgentRegistryTokenPO enrollment(int state) {
        AgentRegistryTokenPO row = new AgentRegistryTokenPO();
        row.setOnceToken(ENROLLMENT);
        row.setUsed(state);
        row.setOnceTokenExpireTime(new Date(System.currentTimeMillis() + 60_000));
        when(enrollments.lockByToken(ENROLLMENT)).thenReturn(row);
        return row;
    }

    private AgentRegistryPO activeCollector() {
        AgentRegistryPO row = new AgentRegistryPO();
        row.setPlatform("AWS");
        row.setRegistryValue("device");
        row.setPersistentToken(SESSION);
        row.setStatus("valid");
        when(agents.findByPersistentToken(SESSION)).thenReturn(row);
        return row;
    }

    private CollectorRecordPO assignment() {
        CollectorRecordPO row = new CollectorRecordPO();
        row.setId(7L);
        row.setRegistryValue("device");
        row.setPlatform("AWS");
        row.setCloudAccountId("account");
        when(records.findLastOne("account", "AWS")).thenReturn(row);
        when(records.lockLatestForAccount("account", "AWS")).thenReturn(row);
        return row;
    }

    private DataPushRequest resource(long recordId) {
        DataPushRequest req = new DataPushRequest();
        req.setData("{\"platform\":\"AWS\",\"cloudAccountId\":\"account\",\"collectRecordId\":" + recordId + "}");
        return req;
    }

    @Test
    void firstEnrollmentBindsAllWorkersToOneInstallation() {
        AgentRegistryTokenPO row = enrollment(0);
        Registry first = registration(1);
        String session = service.registry(first, ENROLLMENT).getContent().getPersistentToken();
        assertTrue(session.startsWith("cr-agent-"));
        assertEquals(first.getRegistryValue(), row.getDeviceId());
        assertEquals(1, row.getUsed());
        row.setOnceTokenExpireTime(new Date(0));
        Agent stored = Agent.newAgent("AWS", first.getRegistryValue(), null, null, first.getSecretKey(), ENROLLMENT, null);
        stored.setPersistentToken(session);
        when(devices.find("AWS", first.getRegistryValue())).thenReturn(stored);
        assertEquals(session, service.registry(first, ENROLLMENT).getContent().getPersistentToken());
        first.setPlatform("GCP");
        assertNotEquals(session, service.registry(first, ENROLLMENT).getContent().getPersistentToken());
        assertThrows(BizException.class, () -> service.registry(registration(2), ENROLLMENT));
        verify(devices, times(3)).save(any());
    }

    @Test
    void rejectsLegacyExpiredAndRevokedEnrollments() {
        Registry registry = registration(1);
        assertThrows(BizException.class, () -> service.registry(registry, "previous-installation-token"));
        AgentRegistryTokenPO row = enrollment(0);
        row.setOnceTokenExpireTime(new Date(0));
        assertThrows(BizException.class, () -> service.registry(registry, ENROLLMENT));
        row.setUsed(2);
        assertEquals("exit", service.registry(registry, ENROLLMENT).getContent().getStatus());
        assertNull(service.registry(registry, ENROLLMENT).getContent().getPersistentToken());
        verifyNoInteractions(devices);
        verify(enrollments, never()).updateByPrimaryKeySelective(any());
    }

    @Test
    void missingLegacyAndInactiveSessionsCannotWrite() {
        assertThrows(BizException.class, () -> service.log(null, new LogRequest()));
        assertThrows(BizException.class, () -> service.acceptResourceData("legacy", resource(7)));
        assertThrows(BizException.class, () -> service.runningFinishSignal("cr-agent-missing", "account", 7L, null));
        AgentRegistryPO row = activeCollector();
        row.setStatus("exit");
        assertThrows(BizException.class, () -> service.runningStartSignal(SESSION, "account", new CollectRecordInfo()));
        verifyNoInteractions(records, resources, logs, tasks, accounts);
    }

    @Test
    void onlyTheCurrentOwnedAssignmentCanWrite() throws Exception {
        activeCollector();
        CollectorRecordPO row = assignment();
        assertThrows(BizException.class, () -> service.acceptResourceData(SESSION, resource(8)));
        row.setRegistryValue("other-device");
        when(accounts.lockEligibleTaskAccount("account", "AWS", null)).thenReturn(new CloudAccountPO());
        assertThrows(BizException.class, () -> service.runningFinishSignal(SESSION, "account", 7L, null));
        row.setRegistryValue("device");
        row.setEndTime(new Date());
        assertThrows(BizException.class, () -> service.acceptResourceData(SESSION, resource(7)));
        row.setEndTime(null);
        row.setPlatform("GCP");
        LogRequest req = new LogRequest();
        req.setType("ACCOUNT");
        req.setPlatform("AWS");
        req.setCloudAccountId("account");
        req.setCollectRecordId(7L);
        assertThrows(BizException.class, () -> service.log(SESSION, req));
        verifyNoInteractions(resources, logs, tasks);
        verify(accounts, never()).setCollectionState(any(), any(), any());
        row.setPlatform("AWS");
        service.acceptResourceData(SESSION, resource(7));
        verify(resources).acceptResourceData(argThat(data -> data.getCollectRecordId() == 7L));
    }

    @Test
    void retriesCannotRepeatTheStartSideEffects() {
        activeCollector();
        CloudAccountPO account = new CloudAccountPO();
        account.setId(31L);
        account.setCloudAccountId("account");
        when(accounts.lockEligibleTaskAccount("account", "AWS", null)).thenReturn(account);
        CollectorRecordPO record = new CollectorRecordPO();
        record.setId(7L);
        record.setPlatform("AWS");
        record.setCloudAccountId("account");
        record.setRegistryValue("device");
        when(records.lockLatestForAccount("account", "AWS")).thenReturn(record);
        CollectRecordInfo request = new CollectRecordInfo();
        request.setCollectRecordId(7L);
        request.setCloudAccountId("account");
        request.setPlatform("AWS");
        request.setEnableCollection(true);
        service.runningStartSignal(SESSION, "account", request);
        service.runningStartSignal(SESSION, "account", request);
        verify(deletions, times(1)).preDeleteByCloudAccountId("account", "AWS");
        verify(records, times(1)).updateByPrimaryKeySelective(record);
    }

    @Test
    void unavailableTaskAccountsCannotAdvanceOrReturnCredentials() {
        AgentRegistryPO agent = activeCollector();
        agent.setSecretKey("test-device-key");
        when(locks.tryLock(anyString(), anyLong())).thenReturn(true);
        when(agents.findList(any())).thenReturn(List.of(agent));
        CollectorTaskPO task = new CollectorTaskPO();
        task.setId(9L);
        task.setStatus("locked");
        task.setRegistryValue("device");
        task.setPlatform("AWS");
        task.setCloudAccountId("account");
        List<Long> taskIds = List.of(9L);
        List<String> sites = List.of("site-a");
        when(tasks.findByIds(taskIds)).thenReturn(List.of(task));
        when(accounts.lockEligibleTaskAccount("account", "AWS", sites)).thenReturn(null);
        assertTrue(service.queryCloudAccountList(SESSION, "device", "AWS", sites, taskIds, 1).getContent().isEmpty());
        verify(tasks, never()).startOwnedTask(anyLong(), anyString(), anyString());
        verifyNoInteractions(records);
    }

    @Test
    void inventoryExposesOnlyTheRowIdForLegacyClients() throws Exception {
        AgentRegistryPO row = new AgentRegistryPO();
        row.setId(10L);
        row.setOnceToken(ENROLLMENT);
        row.setPersistentToken(SESSION);
        row.setSecretKey("test-private-device-key");
        ObjectMapper json = new ObjectMapper();
        String body = json.writeValueAsString(AgentRegistryVO.build(row));
        assertEquals(10L, json.readTree(body).get("onceToken").longValue());
        assertFalse(body.contains(ENROLLMENT));
        assertFalse(body.contains(SESSION));
        assertFalse(body.contains("secretKey"));
        assertFalse(body.contains("persistentToken"));
        assertEquals(10L, json.readValue("{\"onceToken\":10}", ExitAgentRequest.class).getId());
        assertThrows(JsonMappingException.class,
                () -> json.readValue("{\"onceToken\":\"" + ENROLLMENT + "\"}", ExitAgentRequest.class));
    }
}
