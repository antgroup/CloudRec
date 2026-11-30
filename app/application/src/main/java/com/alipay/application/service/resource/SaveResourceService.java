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

import java.io.IOException;

/*
 *@title SaveResouceService
 *@description
 *@author jietian
 *@version 1.0
 *@create 2024/7/29 15:47
 */
public interface SaveResourceService {


    void saveOrUpdateData(DataPushRequest.Data dataPushRequest)
            throws IOException, InterruptedException;


    void acceptResourceData(DataPushRequest.Data dataPushRequest) throws InterruptedException;


    void refreshResourceUpdateTime(String cloudAccountId);
}
