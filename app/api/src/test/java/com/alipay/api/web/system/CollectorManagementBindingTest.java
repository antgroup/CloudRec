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
package com.alipay.api.web.system;

import com.alipay.application.service.collector.AgentService;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class CollectorManagementBindingTest {
    @Test
    void bundledAndCurrentClientsRevokeByPositiveInventoryId() throws Exception {
        AgentService service = mock(AgentService.class);
        AgentController controller = new AgentController();
        ReflectionTestUtils.setField(controller, "agentService", service);
        MockMvc mvc = MockMvcBuilders.standaloneSetup(controller).build();
        String path = "/api/agentApi/exitAgent";
        mvc.perform(post(path).param("onceToken", "8")).andExpect(status().isOk());
        mvc.perform(post(path).param("id", "9")).andExpect(status().isOk());
        mvc.perform(post(path)).andExpect(status().isBadRequest());
        mvc.perform(post(path).param("onceToken", "cr-enroll-test")).andExpect(status().isBadRequest());
        verify(service).exitAgent(8L);
        verify(service).exitAgent(9L);
        verifyNoMoreInteractions(service);
    }
}
