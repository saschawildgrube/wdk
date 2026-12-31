<?php

	require_once(GetWDKDir()."wdk_http.inc");
	require_once(GetWDKDir()."wdk_url.inc");
	require_once(GetWDKDir()."wdk_json.inc");

	// Stateless OAuth 2.0 client. All endpoint, client and grant data is supplied
	// by the caller. No configuration, sessions, database, website login or OIDC.
	// See quality/tests/wdk-oauth2/test_oauth2.php for executable examples.
	//
	// OAuth2AuthorizationURL(options): endpoint, client_id, redirect_uri, state,
	// code_verifier; optional scope and parameters (provider-specific fields).
	// The caller generates a fresh unpredictable state and PKCE verifier per
	// authorization, stores them securely, validates returned state before code
	// exchange, and consumes them once. Verifiers must have 43-128 unreserved
	// characters, generated from at least 32 cryptographically random bytes.
	//
	// OAuth2TokenRequest(options): endpoint, client_id, grant_type; optional
	// auth_method (none/client_secret_basic/client_secret_post), client_secret,
	// scope, parameters, timeout (positive seconds, default 60).
	// authorization_code requires code, redirect_uri and code_verifier.
	// refresh_token requires refresh_token. client_credentials requires auth.
	// OAuth2RevokeToken(options): same client options, token and optional
	// token_type_hint (access_token/refresh_token); no grant_type or scope.
	//
	// Builders return false on invalid arguments. Requests always return an array:
	// success (bool), statuscode (int, 0 before an HTTP response), data (decoded
	// provider object), error (local or provider code), reason (local validation
	// code only, never provider text). Never log data or provider errors: they can
	// contain tokens. Local errors: invalid_request, transport_error,
	// invalid_response, http_error. Tokens, expiry and rotation remain caller-owned.

	function OAuth2PKCEChallenge($strVerifier)
	{
		if (!is_string($strVerifier))
		{
			return false;
		}
		if (!RegExpMatch($strVerifier,'/^[A-Za-z0-9._~-]{43,128}$/D'))
		{
			return false;
		}
		return rtrim(strtr(base64_encode(hash("sha256",$strVerifier,true)),"+/","-_"),"=");
	}

	// Validate keys before accessing input; reject typos and irrelevant options.
	function OAuth2CheckOptions($arrayOptions,$arrayAllowed,$arrayRequired)
	{
		if (!is_array($arrayOptions))
		{
			return false;
		}
		foreach ($arrayOptions as $strName => $vValue)
		{
			if (!in_array($strName,$arrayAllowed,true))
			{
				return false;
			}
			if (!in_array($strName,array("parameters","timeout"),true))
			{
				if (!is_string($vValue))
				{
					return false;
				}
			}
		}
		foreach ($arrayRequired as $strName)
		{
			if (!isset($arrayOptions[$strName]))
			{
				return false;
			}
			if (!is_string($arrayOptions[$strName]))
			{
				return false;
			}
			if ($arrayOptions[$strName] === "")
			{
				return false;
			}
		}
		return true;
	}

	// HTTPS endpoints only, without credentials or fragments. Query parameters
	// are preserved but cannot duplicate protocol fields or supplied parameters.
	function OAuth2CheckEndpoint($strEndpoint,$arrayParameters)
	{
		if (!is_string($strEndpoint))
		{
			return false;
		}
		if (!RegExpMatch($strEndpoint,'~^https://[^/?#]+~i'))
		{
			return false;
		}
		if (RegExpMatch($strEndpoint,'/[\x00-\x20\x7f]/'))
		{
			return false;
		}
		$arrayURL = parse_url($strEndpoint);
		if ($arrayURL === false)
		{
			return false;
		}
		if (empty($arrayURL["host"]))
		{
			return false;
		}
		$arrayForbidden = array("user","pass","fragment");
		foreach ($arrayForbidden as $strName)
		{
			if (isset($arrayURL[$strName]))
			{
				return false;
			}
		}
		$strQuery = "";
		if (isset($arrayURL["query"]))
		{
			$strQuery = $arrayURL["query"];
		}
		$arrayPairs = explode("&",$strQuery);
		foreach ($arrayPairs as $strPair)
		{
			$arrayPair = explode("=",$strPair,2);
			$strName = StringURLDecode($arrayPair[0]);
			if (in_array($strName,OAuth2ReservedParameters(),true))
			{
				return false;
			}
			if (ArrayKeyExists($arrayParameters,$strName))
			{
				return false;
			}
		}
		return true;
	}

	function OAuth2ReservedParameters()
	{
		return array
		(
			"response_type","client_id","client_secret","redirect_uri","state",
			"code_challenge","code_challenge_method","code_verifier","code",
			"grant_type","refresh_token","scope","token","token_type_hint"
		);
	}

	function OAuth2MergeParameters($arrayParameters,$arrayExtra)
	{
		if (!is_array($arrayExtra))
		{
			return false;
		}
		foreach ($arrayExtra as $strName => $vValue)
		{
			if (!is_string($strName))
			{
				return false;
			}
			if ($strName === "")
			{
				return false;
			}
			if (in_array($strName,OAuth2ReservedParameters(),true))
			{
				return false;
			}
			if (!is_scalar($vValue))
			{
				return false;
			}
			$arrayParameters[$strName] = $vValue;
		}
		return $arrayParameters;
	}

	function OAuth2AuthorizationURL($arrayOptions)
	{
		$arrayRequired = array("endpoint","client_id","redirect_uri","state","code_verifier");
		$arrayAllowed = array_merge($arrayRequired,array("scope","parameters"));
		if (!OAuth2CheckOptions($arrayOptions,$arrayAllowed,$arrayRequired))
		{
			return false;
		}
		$arrayOptions = array_merge(array("parameters" => array()),$arrayOptions);
		$strChallenge = OAuth2PKCEChallenge($arrayOptions["code_verifier"]);
		if ($strChallenge === false)
		{
			return false;
		}
		$arrayParameters = array
		(
			"response_type" => "code",
			"client_id" => $arrayOptions["client_id"],
			"redirect_uri" => $arrayOptions["redirect_uri"],
			"state" => $arrayOptions["state"],
			"code_challenge" => $strChallenge,
			"code_challenge_method" => "S256"
		);
		if (isset($arrayOptions["scope"]))
		{
			$arrayParameters["scope"] = $arrayOptions["scope"];
		}
		$arrayParameters = OAuth2MergeParameters($arrayParameters,$arrayOptions["parameters"]);
		if ($arrayParameters === false)
		{
			return false;
		}
		if (!OAuth2CheckEndpoint($arrayOptions["endpoint"],$arrayParameters))
		{
			return false;
		}
		return MakeURL($arrayOptions["endpoint"],$arrayParameters,false);
	}

	// Build the exact HttpRequest interface arguments, without network activity.
	function OAuth2RequestOptions($arrayOptions,$bRevoke = false)
	{
		if (!is_bool($bRevoke))
		{
			return false;
		}
		$arrayRequired = array("endpoint","client_id");
		$arrayAllowed = array("endpoint","client_id","client_secret","auth_method","parameters","timeout");
		if ($bRevoke)
		{
			$arrayRequired[] = "token";
			$arrayAllowed = array_merge($arrayAllowed,array("token","token_type_hint"));
		}
		else
		{
			if (!is_array($arrayOptions))
			{
				return false;
			}
			$strGrant = ArrayGetValue($arrayOptions,"grant_type");
			$arrayGrantFields = array
			(
				"authorization_code" => array("code","redirect_uri","code_verifier"),
				"client_credentials" => array(),
				"refresh_token" => array("refresh_token")
			);
			if (!is_string($strGrant))
			{
				return false;
			}
			if (!ArrayKeyExists($arrayGrantFields,$strGrant))
			{
				return false;
			}
			$arrayRequired = array_merge($arrayRequired,array("grant_type"),$arrayGrantFields[$strGrant]);
			$arrayAllowed = array_merge($arrayAllowed,array("grant_type","scope"),$arrayGrantFields[$strGrant]);
		}
		if (!OAuth2CheckOptions($arrayOptions,$arrayAllowed,$arrayRequired))
		{
			return false;
		}
		$arrayOptions = array_merge(array("auth_method" => "none","parameters" => array(),"timeout" => 60),$arrayOptions);
		$strAuth = $arrayOptions["auth_method"];
		if (!in_array($strAuth,array("none","client_secret_basic","client_secret_post"),true))
		{
			return false;
		}
		if ($strAuth === "none")
		{
			if (isset($arrayOptions["client_secret"]))
			{
				return false;
			}
			if (!$bRevoke)
			{
				if ($strGrant === "client_credentials")
				{
					return false;
				}
			}
		}
		else if (ArrayGetValue($arrayOptions,"client_secret") === "")
		{
			return false;
		}
		if (isset($arrayOptions["code_verifier"]))
		{
			if (OAuth2PKCEChallenge($arrayOptions["code_verifier"]) === false)
			{
				return false;
			}
		}
		if (isset($arrayOptions["token_type_hint"]))
		{
			if (!in_array($arrayOptions["token_type_hint"],array("access_token","refresh_token"),true))
			{
				return false;
			}
		}
		$nTimeout = $arrayOptions["timeout"];
		if (!is_int($nTimeout))
		{
			return false;
		}
		if ($nTimeout <= 0)
		{
			return false;
		}
		$arrayParameters = $arrayOptions;
		$arrayLocal = array("endpoint","auth_method","parameters","timeout","client_secret");
		foreach ($arrayLocal as $strName)
		{
			unset($arrayParameters[$strName]);
		}
		$arrayHeaders = array
		(
			"Accept" => "application/json",
			"Content-Type" => "application/x-www-form-urlencoded"
		);
		if ($strAuth === "client_secret_basic")
		{
			$strCredentials = StringURLEncode($arrayOptions["client_id"]).":".StringURLEncode($arrayOptions["client_secret"]);
			$arrayHeaders["Authorization"] = "Basic ".base64_encode($strCredentials);
			unset($arrayParameters["client_id"]);
		}
		else if ($strAuth === "client_secret_post")
		{
			$arrayParameters["client_secret"] = $arrayOptions["client_secret"];
		}
		$arrayParameters = OAuth2MergeParameters($arrayParameters,$arrayOptions["parameters"]);
		if ($arrayParameters === false)
		{
			return false;
		}
		if (!OAuth2CheckEndpoint($arrayOptions["endpoint"],$arrayParameters))
		{
			return false;
		}
		return array
		(
			"url" => $arrayOptions["endpoint"],
			"mode" => "post",
			"body" => MakeURLParameters($arrayParameters),
			"headers" => $arrayHeaders,
			"timeout" => $nTimeout,
			"headersinoutput" => true,
			"verifytls" => true
		);
	}

	function OAuth2Result($strError,$nStatus = 0,$arrayData = array(),$strReason = "")
	{
		return array
		(
			"success" => ($strError === ""),
			"statuscode" => $nStatus,
			"data" => $arrayData,
			"error" => $strError,
			"reason" => $strReason
		);
	}

	function OAuth2ParseResponse($vResponse,$bRevoke = false)
	{
		if ($vResponse === false)
		{
			return OAuth2Result("transport_error");
		}
		if (!is_string($vResponse))
		{
			return OAuth2Result("invalid_response",0,array(),"invalid_http");
		}
		// Skip interim responses and HTTPS proxy CONNECT headers. HttpRequest
		// does not follow redirects, so credentials are never forwarded to them.
		do
		{
			if (!RegExpMatch($vResponse,'~^HTTP/[0-9.]+ [1-5][0-9]{2}(?: [^\r\n]*)?\r\n~'))
			{
				return OAuth2Result("invalid_response",0,array(),"invalid_http");
			}
			$arrayResponse = ParseHttpResponse($vResponse);
			$nStatus = (int)$arrayResponse["statuscode"];
			$vResponse = $arrayResponse["content"];
			$bNext = ($nStatus >= 100);
			if ($nStatus >= 200)
			{
				$bNext = false;
				if ($nStatus === 200)
				{
					$bNext = RegExpMatch($arrayResponse["headers"],'~^HTTP/[0-9.]+ 200 Connection established~i');
				}
			}
		}
		while ($bNext);

		if ($nStatus === 0)
		{
			return OAuth2Result("invalid_response",0,array(),"invalid_http");
		}
		if ($bRevoke)
		{
			// RFC 7009: successful revocation has status 200; ignore its body.
			if ($nStatus === 200)
			{
				return OAuth2Result("",$nStatus);
			}
		}
		$arrayData = false;
		if (substr(ltrim($vResponse),0,1) === "{")
		{
			$arrayData = JsonDecode($vResponse);
		}
		if (is_array($arrayData))
		{
			if (ArrayKeyExists($arrayData,"error"))
			{
				if (!is_string($arrayData["error"]))
				{
					return OAuth2Result("invalid_response",$nStatus,array(),"invalid_error");
				}
				if ($arrayData["error"] === "")
				{
					return OAuth2Result("invalid_response",$nStatus,array(),"invalid_error");
				}
				return OAuth2Result($arrayData["error"],$nStatus,$arrayData);
			}
		}
		// Providers such as Saxo return 201 for issued/rotated tokens. Accept
		// successful HTTP statuses, then validate the complete token response.
		// Revocation retains its separate RFC 7009 status-200 contract.
		if ($bRevoke)
		{
			return OAuth2Result("http_error",$nStatus);
		}
		if ($nStatus < 200)
		{
			return OAuth2Result("http_error",$nStatus);
		}
		if ($nStatus >= 300)
		{
			return OAuth2Result("http_error",$nStatus);
		}
		if (!is_array($arrayData))
		{
			return OAuth2Result("invalid_response",$nStatus,array(),"invalid_json_object");
		}
		$arrayRequired = array("access_token","token_type");
		foreach ($arrayRequired as $strName)
		{
			$vValue = ArrayGetValue($arrayData,$strName);
			if (!is_string($vValue))
			{
				return OAuth2Result("invalid_response",$nStatus,array(),"invalid_".$strName);
			}
			if ($vValue === "")
			{
				return OAuth2Result("invalid_response",$nStatus,array(),"invalid_".$strName);
			}
		}
		if (ArrayKeyExists($arrayData,"expires_in"))
		{
			if (!is_int($arrayData["expires_in"]))
			{
				return OAuth2Result("invalid_response",$nStatus,array(),"invalid_expires_in");
			}
			if ($arrayData["expires_in"] < 0)
			{
				return OAuth2Result("invalid_response",$nStatus,array(),"invalid_expires_in");
			}
		}
		$arrayOptional = array("refresh_token","scope");
		foreach ($arrayOptional as $strName)
		{
			if (ArrayKeyExists($arrayData,$strName))
			{
				if (!is_string($arrayData[$strName]))
				{
					return OAuth2Result("invalid_response",$nStatus,array(),"invalid_".$strName);
				}
			}
		}
		return OAuth2Result("",$nStatus,$arrayData);
	}

	function OAuth2TokenRequest($arrayOptions)
	{
		$arrayRequest = OAuth2RequestOptions($arrayOptions);
		if ($arrayRequest === false)
		{
			return OAuth2Result("invalid_request");
		}
		return OAuth2ParseResponse(HttpRequest($arrayRequest));
	}

	function OAuth2RevokeToken($arrayOptions)
	{
		$arrayRequest = OAuth2RequestOptions($arrayOptions,true);
		if ($arrayRequest === false)
		{
			return OAuth2Result("invalid_request");
		}
		return OAuth2ParseResponse(HttpRequest($arrayRequest),true);
	}
