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
package com.alipay.api.config.filter;

import com.alipay.api.config.MessageConfig;
import com.alipay.api.config.filter.annotation.aop.OpenApi;
import com.alipay.api.config.filter.annotation.aop.OpenApiAspect;
import com.alipay.api.config.handler.GlobalExceptionHandler;
import com.alipay.api.web.openapi.OpenApiController;
import com.alipay.application.service.account.CloudAccountService;
import com.alipay.application.service.common.Platform;
import com.alipay.application.service.resource.IQueryResource;
import com.alipay.application.service.rule.WhitedRuleService;
import com.alipay.application.service.system.OpenApiService;
import com.alipay.application.service.system.TenantService;
import com.alipay.application.service.system.domain.User;
import com.alipay.application.service.system.domain.enums.Status;
import com.alipay.application.service.system.domain.repo.UserRepository;
import com.alipay.application.service.system.utils.DigestSignUtils;
import com.alipay.application.service.system.utils.PortalSessionService;
import com.alipay.application.share.vo.ApiResponse;
import com.alipay.dao.mapper.CloudAccountMapper;
import com.alipay.dao.mapper.OpenApiAuthMapper;
import com.alipay.dao.mapper.UserMapper;
import com.alipay.dao.po.OpenApiAuthPO;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpSession;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.*;

import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** Starts embedded Tomcat with the application's MVC configuration and interceptors. */
@SpringBootTest(classes = WebCompatibilityTest.Config.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"server.address=127.0.0.1", "spring.main.banner-mode=off"})
@MockitoBean(types = {CloudAccountService.class, CloudAccountMapper.class, IQueryResource.class,
        WhitedRuleService.class, Platform.class, TenantService.class})
class WebCompatibilityTest {
    private static final String ACCOUNT_LIST = "/api/open/v1/queryCloudAccountList?platform=TEST";
    @LocalServerPort int port;
    @MockitoBean OpenApiAuthMapper openApiAuthMapper;
    @MockitoBean UserRepository userRepository;
    @MockitoBean OpenApiService openApiService;
    private final ObjectMapper json = new ObjectMapper();
    private final HttpClient client = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();

    private HttpResponse<String> get(String path) throws Exception {
        return get(path, Map.of());
    }

    private HttpResponse<String> get(String path, Map<String, String> headers) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path));
        headers.forEach(request::header);
        return client.send(request.GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void servesJsonAndClasspathStaticResource() throws Exception {
        assertEquals("ok", json.readTree(get("/public/probe").body()).get("status").asText());
        var resource = get("/dependency-smoke.txt");
        assertEquals(200, resource.statusCode());
        assertEquals("local-static-probe", resource.body().trim());
    }

    @Test
    void keepsPermissionInterceptorAndSessionBehavior() throws Exception {
        var rejected = json.readTree(get("/api/dependency/probe").body());
        assertEquals(401, rejected.get("code").asInt());
        assertEquals("USER_NOT_LOGIN", rejected.get("content").asText());
        assertEquals("1", get("/public/session").body());
        assertEquals("2", get("/public/session").body());
    }

    @Test
    void openApiControllerRequiresASignatureByDefault() throws Exception {
        assertTrue(OpenApiController.class.isAnnotationPresent(OpenApi.class));
        var rejected = json.readTree(get(ACCOUNT_LIST).body());
        assertEquals(401, rejected.get("code").asInt());
        assertEquals("OPENAPI_AUTH_FAILED", rejected.get("content").asText());
        verifyNoInteractions(openApiService);
    }

    @ParameterizedTest
    @ValueSource(strings = {"V1", "V2"})
    void acceptsExistingOpenApiSignaturesWithoutAPortalSession(String version) throws Exception {
        String key = "test-key";
        String secret = "test-secret";
        String timestamp = Long.toString(Instant.now().getEpochSecond());
        var credential = new OpenApiAuthPO();
        credential.setSecretKey(secret);
        credential.setOwnerUid(7L);
        credential.setUserId("integration-owner");
        User owner = new User();
        owner.setId(7L);
        owner.setUserId("integration-owner");
        owner.setStatus(Status.valid);
        when(openApiAuthMapper.findByAccessKey(key)).thenReturn(credential);
        when(userRepository.find("integration-owner")).thenReturn(owner);
        when(openApiService.queryCloudAccountList("TEST")).thenReturn(new ApiResponse<>(List.of()));

        String signature = version.equals("V2")
                ? DigestUtils.sha256Hex(String.join("|", key, timestamp, "platform=TEST", secret))
                : DigestUtils.md5Hex(key + timestamp + secret);
        var response = json.readTree(get(ACCOUNT_LIST,
                Map.of("version", version, "access-key", key, "timestamp", timestamp, "sign", signature)).body());
        assertEquals(200, response.get("code").asInt());
        verify(openApiService).queryCloudAccountList("TEST");
    }

    @Test
    void unmarkedRouteUnderOpenApiPrefixRequiresLogin() throws Exception {
        var rejected = json.readTree(get("/api/open/v1/unmarked-test").body());
        assertEquals(401, rejected.get("code").asInt());
        assertEquals("USER_NOT_LOGIN", rejected.get("content").asText());
    }

    @Test
    void disallowedFieldRemainsProtectedUnderTurkishLocale() throws Exception {
        Locale original = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            var body = json.readTree(get("/public/form?id=attempt&name=allowed").body());
            assertTrue(body.get("id").isNull());
            assertEquals("allowed", body.get("name").asText());
        } finally {
            Locale.setDefault(original);
        }
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration(excludeName = {
            "org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration",
            "org.springframework.boot.autoconfigure.jdbc.DataSourceTransactionManagerAutoConfiguration",
            "org.mybatis.spring.boot.autoconfigure.MybatisAutoConfiguration"})
    @Import({WebMvcConfig.class, MessageConfig.class, PermissionInterceptor.class, PortalSessionService.class, OpenApiInterceptor.class,
            LangContextInterceptor.class, GlobalExceptionHandler.class, Probe.class,
            OpenApiController.class, OpenApiAspect.class, DigestSignUtils.class})
    static class Config {
        @Bean UserMapper userMapper() { return mock(UserMapper.class); }
    }

    @RestController
    static class Probe {
        @GetMapping({"/public/probe", "/api/dependency/probe", "/api/open/v1/unmarked-test"})
        Map<String, String> probe() { return Map.of("status", "ok"); }
        @GetMapping("/public/session")
        String session(HttpSession session) {
            Integer previous = (Integer) session.getAttribute("counter");
            int next = previous == null ? 1 : previous + 1;
            session.setAttribute("counter", next);
            return Integer.toString(next);
        }
        @InitBinder("form")
        void protect(WebDataBinder binder) { binder.setDisallowedFields("ID"); }
        @GetMapping("/public/form")
        Form form(@ModelAttribute("form") Form form) { return form; }
    }

    public static class Form {
        private String id;
        private String name;
        public String getId() { return id; }
        public void setId(String id) { this.id = id; }
        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
    }
}
