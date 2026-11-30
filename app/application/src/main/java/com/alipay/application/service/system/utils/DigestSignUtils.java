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
package com.alipay.application.service.system.utils;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.alipay.application.share.vo.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.lang3.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Send the secretKey to the calling system for the calling system to call the portal system interface for authentication.
 * The request headers for calling the system include App-Key (calling system name), Timestamp (timestamp), App-Sign
 * appSign generation rules: DigestUtils.md5Hex(accessKey + timestamp + secretKey)
 * <p>
 * After receiving the request, parse the request header field and generate appSign locally,
 * Rule: DigestUtils.md5Hex(accessKey + timestamp + secretKey)
 * Then compare whether the two are the same, if they are the same, they are released, if they are different, they are truncated.
 */
@Component
public class DigestSignUtils {

    private static final Logger logger = LoggerFactory.getLogger(DigestSignUtils.class);
    
    public static final String TIMESTAMP = "timestamp";
    public static final String ACCESS_KEY_NAME = "access-key";
    public static final String SIGN = "sign";
    
    // Timestamp validity window in seconds (5 minutes)
    private static final long TIMESTAMP_VALIDITY_WINDOW = 300;
    
    // Maximum length for input parameters to prevent DoS attacks
    private static final int MAX_PARAM_LENGTH = 256;
    
    // Delimiter for secure string concatenation
    private static final String DELIMITER = "|";


    /**
     * Authenticate API request with version compatibility
     * Automatically selects V1 or V2 authentication based on header content
     *
     * @param request HTTP request containing authentication headers
     * @return ApiResponse indicating authentication result
     */
    public ApiResponse<String> isAuth(HttpServletRequest request, String secretKey) {
        if (StringUtils.isBlank(secretKey)) {
            return new ApiResponse<>(ApiResponse.ACCESS_DENIED, "Authentication failed");
        }
        if ("V2".equalsIgnoreCase(request.getHeader("version"))) {
            return isAuthV2(request, secretKey);
        }
        return isAuthV1(request, secretKey);
    }

    private ApiResponse<String> isAuthV1(HttpServletRequest request, String secretKey) {
        String timeStamp = request.getHeader(TIMESTAMP);
        String accessKey = request.getHeader(ACCESS_KEY_NAME);
        String appSign = request.getHeader(SIGN);
        if (StringUtils.isEmpty(timeStamp) || StringUtils.isEmpty(accessKey) || StringUtils.isEmpty(appSign)) {
            return new ApiResponse<>(ApiResponse.ACCESS_DENIED, "Authentication failed");
        }

        String realAppSign = DigestUtils.md5Hex(accessKey + timeStamp + secretKey);

        //If the comparison is successful, it will be released.
        if (StringUtils.equals(appSign, realAppSign)) {
            return ApiResponse.SUCCESS;
        }

        return ApiResponse.FAIL;
    }

    /**
     * Authenticate API request using signature verification
     * 
     * @param request HTTP request containing authentication headers
     * @return ApiResponse indicating authentication result
     */
    private ApiResponse<String> isAuthV2(HttpServletRequest request, String secretKey) {
        try {
            String timeStamp = request.getHeader(TIMESTAMP);
            String accessKey = request.getHeader(ACCESS_KEY_NAME);
            String appSign = request.getHeader(SIGN);

            // Validate input parameters
            if (!isValidInput(timeStamp, accessKey, appSign)) {
                logger.warn("Authentication failed: invalid input parameters");
                return new ApiResponse<>(ApiResponse.ACCESS_DENIED, "Authentication failed");
            }

            // Validate timestamp to prevent replay attacks
            if (!isValidTimestamp(timeStamp)) {
                logger.warn("Authentication failed: invalid timestamp for accessKey: {}", accessKey);
                return new ApiResponse<>(ApiResponse.ACCESS_DENIED, "Authentication failed");
            }

            String realAppSign = generateSignatureWithParams(request, accessKey, timeStamp, secretKey);

            // Compare signatures using constant-time comparison
            if (MessageDigest.isEqual(appSign.getBytes(StandardCharsets.UTF_8), 
                                    realAppSign.getBytes(StandardCharsets.UTF_8))) {
                logger.info("Authentication successful for accessKey: {}", accessKey);
                return ApiResponse.SUCCESS;
            }

            logger.warn("Authentication failed: signature mismatch for accessKey: {}", accessKey);
            return new ApiResponse<>(ApiResponse.ACCESS_DENIED, "Authentication failed");
            
        } catch (Exception e) {
            logger.error("Authentication error: {}", e.getMessage(), e);
            return new ApiResponse<>(ApiResponse.ACCESS_DENIED, "Authentication failed");
        }
    }

    /**
     * Validate input parameters for null, empty, and length constraints
     * 
     * @param timeStamp timestamp parameter
     * @param accessKey access key parameter
     * @param appSign application signature parameter
     * @return true if all parameters are valid, false otherwise
     */
    private boolean isValidInput(String timeStamp, String accessKey, String appSign) {
        return !StringUtils.isEmpty(timeStamp) && timeStamp.length() <= MAX_PARAM_LENGTH &&
               !StringUtils.isEmpty(accessKey) && accessKey.length() <= MAX_PARAM_LENGTH &&
               !StringUtils.isEmpty(appSign) && appSign.length() <= MAX_PARAM_LENGTH;
    }
    
    /**
     * Validate timestamp to prevent replay attacks
     * 
     * @param timeStamp timestamp string in seconds
     * @return true if timestamp is within valid window, false otherwise
     */
    private boolean isValidTimestamp(String timeStamp) {
        try {
            long requestTime = Long.parseLong(timeStamp);
            long currentTime = Instant.now().getEpochSecond();
            long timeDifference = Math.abs(currentTime - requestTime);
            return timeDifference <= TIMESTAMP_VALIDITY_WINDOW;
        } catch (NumberFormatException e) {
            logger.warn("Invalid timestamp format: {}", timeStamp);
            return false;
        }
    }
    
    /**
     * Generate SHA-256 signature including request parameters
     *
     * @param request the HTTP servlet request
     * @param accessKey the access key
     * @param timeStamp the timestamp
     * @param secretKey the secret key
     * @return SHA-256 signature in hexadecimal format
     */
    private static String generateSignatureWithParams(HttpServletRequest request, String accessKey, String timeStamp, String secretKey) {
         try {
             // Get all request parameters and build sorted parameter string
             Map<String, String> allParams = getAllRequestParams(request);
             String sortedParamString = buildSortedParamString(allParams);
             
             // Use secure string concatenation with delimiter: accessKey|timestamp|sortedParams|secretKey
             String data = accessKey + DELIMITER + timeStamp + DELIMITER + sortedParamString + DELIMITER + secretKey;
             
             MessageDigest digest = MessageDigest.getInstance("SHA-256");
             byte[] hash = digest.digest(data.getBytes(StandardCharsets.UTF_8));
             return bytesToHex(hash);
         } catch (NoSuchAlgorithmException e) {
              logger.error("SHA-256 algorithm not available", e);
              throw new RuntimeException("Signature generation failed", e);
          }
     }

    /**
      * Get all request parameters from the HTTP request
      * Supports both URL query parameters and JSON request body parameters
      *
      * @param request the HTTP servlet request
      * @return map of all request parameters
      */
     private static Map<String, String> getAllRequestParams(HttpServletRequest request) {
         LinkedHashMap<String, String> params = new LinkedHashMap<>();
         
         // Get URL query parameters
         Enumeration<String> paramNames = request.getParameterNames();
         while (paramNames.hasMoreElements()) {
             String paramName = paramNames.nextElement();
             String paramValue = request.getParameter(paramName);
             // Exclude authentication-related parameters and validate length
              if (paramValue != null && paramValue.length() <= MAX_PARAM_LENGTH 
                      && !ACCESS_KEY_NAME.equals(paramName) && !TIMESTAMP.equals(paramName) && !SIGN.equals(paramName)) {
                 params.put(paramName, paramValue);
             }
         }
         
         // Extract parameters from JSON request body for POST requests
         if ("POST".equalsIgnoreCase(request.getMethod())) {
             String contentType = request.getContentType();
             if (contentType != null && contentType.toLowerCase().contains("application/json")) {
                 Map<String, String> jsonParams = extractJsonParams(request);
                 // Merge JSON parameters with query parameters, JSON params take precedence
                 for (Map.Entry<String, String> entry : jsonParams.entrySet()) {
                     String paramName = entry.getKey();
                     String paramValue = entry.getValue();
                     if (paramValue != null && paramValue.length() <= MAX_PARAM_LENGTH 
                             && !ACCESS_KEY_NAME.equals(paramName) && !TIMESTAMP.equals(paramName) && !SIGN.equals(paramName)) {
                         params.put(paramName, paramValue);
                     }
                 }
             }
         }
         
         return params;
     }
 
    /**
     * Extract parameters from JSON request body
     * Handles cases where the request body has already been read by using a cached wrapper
     * Uses recursive flattening to handle nested objects and arrays
     *
     * @param request the HTTP servlet request
     * @return map of parameters extracted from JSON body
     */
    private static Map<String, String> extractJsonParams(HttpServletRequest request) {
        Map<String, String> params = new HashMap<>();

        try {
            String jsonBody = null;

            // Check if request is already a cached wrapper
            if (request instanceof CachedBodyHttpServletRequest) {
                jsonBody = ((CachedBodyHttpServletRequest) request).getBody();
            } else {
                // Try to read from the request directly
                // This may fail if the stream has already been consumed
                try {
                    StringBuilder sb = new StringBuilder();
                    try (BufferedReader reader = request.getReader()) {
                        String line;
                        while ((line = reader.readLine()) != null) {
                            sb.append(line);
                        }
                    }
                    jsonBody = sb.toString();
                } catch (IllegalStateException e) {
                    // getReader() has already been called, try to create a cached wrapper
                    logger.warn("Request body has already been read, attempting to create cached wrapper");
                    try {
                        CachedBodyHttpServletRequest cachedRequest = new CachedBodyHttpServletRequest(request);
                        jsonBody = cachedRequest.getBody();
                    } catch (Exception ex) {
                        logger.warn("Failed to create cached request wrapper: {}", ex.getMessage());
                        return params; // Return empty params if we can't read the body
                    }
                }
            }

            if (jsonBody != null && !jsonBody.trim().isEmpty()) {
                try {
                    JSONObject jsonObject = JSON.parseObject(jsonBody);
                    // Use recursive flattening for better handling of nested structures
                    Map<String, Object> flattenedParams = new HashMap<>();
                    for (String key : jsonObject.keySet()) {
                        Object value = jsonObject.get(key);
                        processObject(flattenedParams, key, value);
                    }

                    // Convert flattened object map to string map
                    for (Map.Entry<String, Object> entry : flattenedParams.entrySet()) {
                        params.put(entry.getKey(), entry.getValue().toString());
                    }
                } catch (Exception e) {
                    logger.warn("Failed to parse JSON body: {}", e.getMessage());
                }
            }

        } catch (Exception e) {
            logger.warn("Failed to extract JSON parameters: {}", e.getMessage());
        }

        return params;
    }

    /**
     * Recursively process object to flatten complex objects (Map and List) into flat key-value pairs
     * This approach provides better handling of nested structures compared to simple normalization
     *
     * @param map   the original key-value collection that will be recursively updated
     * @param key   the current processing key, which will contain nested path information as recursion deepens
     * @param value the value corresponding to the key, can be nested Map, List or other types
     */
    private static void processObject(Map<String, Object> map, String key, Object value) {
        // If value is null, no further processing needed
        if (value == null) {
            return;
        }

        if (key == null) {
            key = "";
        }

        // When value is List type, iterate through each element in the List and process recursively
        if (value instanceof List<?>) {
            List<?> list = (List<?>) value;
            for (int i = 0; i < list.size(); ++i) {
                processObject(map, key + "." + (i + 1), list.get(i));
            }
        } else if (value instanceof Map<?, ?>) {
            // When value is Map type, iterate through each key-value pair in the Map and process recursively
            Map<?, ?> subMap = (Map<?, ?>) value;
            for (Map.Entry<?, ?> entry : subMap.entrySet()) {
                processObject(map, key + "." + entry.getKey().toString(), entry.getValue());
            }
        } else if (value instanceof JSONArray) {
            // Handle JSONArray from fastjson
            JSONArray array = (JSONArray) value;
            for (int i = 0; i < array.size(); i++) {
                processObject(map, key + "." + (i + 1), array.get(i));
            }
        } else if (value instanceof JSONObject) {
            // Handle JSONObject from fastjson
            JSONObject obj = (JSONObject) value;
            for (String objKey : obj.keySet()) {
                processObject(map, key + "." + objKey, obj.get(objKey));
            }
        } else {
            // For keys starting with ".", remove the leading "." to maintain key continuity
            if (key.startsWith(".")) {
                key = key.substring(1);
            }

            // For byte[] type values, convert them to UTF-8 encoded strings
            if (value instanceof byte[]) {
                map.put(key, new String((byte[]) value, StandardCharsets.UTF_8));
            } else {
                // For other types of values, convert directly to string
                map.put(key, String.valueOf(value));
            }
        }
    }

     /**
      * Build sorted parameter string from parameter map
      *
      * @param params map of parameters
      * @return sorted parameter string
      */
     private static String buildSortedParamString(Map<String, String> params) {
         if (params.isEmpty()) {
             return "";
         }
         return params.entrySet().stream()
                 .sorted(Map.Entry.comparingByKey())
                 .map(entry -> entry.getKey() + "=" + entry.getValue())
                 .collect(Collectors.joining("&"));
     }

    /**
     * Convert byte array to lowercase hexadecimal string
     * 
     * @param bytes byte array to convert
     * @return lowercase hexadecimal string
     */
    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
