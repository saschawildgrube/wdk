<?php

	require_once(GetWDKDir()."wdk_oauth2.inc");

	class CTest extends CUnitTest
	{
		function __construct()
		{
			parent::__construct("OAuth 2.0 PKCE, grants, revocation and response validation (offline)");
		}

		function CheckValue($strCase,$vActual,$vExpected)
		{
			$this->Trace("Checking: ".$strCase);
			if ($vActual !== $vExpected)
			{
				$this->Trace("FAILED: ".$strCase);
				$this->SetResult(false);
			}
		}

		function CheckResponse($strCase,$vResponse,$strError,$nStatus = 200,$bRevoke = false)
		{
			$arrayResult = OAuth2ParseResponse($vResponse,$bRevoke);
			$this->CheckValue($strCase." error",$arrayResult["error"],$strError);
			$this->CheckValue($strCase." status",$arrayResult["statuscode"],$nStatus);
			$this->CheckValue($strCase." success",$arrayResult["success"],$strError === "");
		}

		function OnTest()
		{
			parent::OnTest();
			$this->SetResult(true);
			// RFC 7636 Appendix B test vector, never used as production randomness.
			$strVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
			$strChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
			$this->CheckValue("S256 vector",OAuth2PKCEChallenge($strVerifier),$strChallenge);
			$arrayInvalidVerifiers = array(null,123,array(),"",str_repeat("a",42),str_repeat("a",129),str_repeat("a",42)."+",$strVerifier."\n");
			foreach ($arrayInvalidVerifiers as $vVerifier)
			{
				$this->CheckValue("Invalid verifier",OAuth2PKCEChallenge($vVerifier),false);
			}
			$this->CheckValue("Maximum verifier",strlen(OAuth2PKCEChallenge(str_repeat("~",128))),43);

			$arrayAuthorization = array
			(
				"endpoint" => "https://provider.example/authorize?tenant=example",
				"client_id" => "client + &",
				"redirect_uri" => "https://client.example/callback?a=1&b=2",
				"state" => "caller-generated-state+&",
				"code_verifier" => $strVerifier,
				"scope" => "read write",
				"parameters" => array("audience" => "https://api.example/","prompt" => "consent")
			);
			$strURL = OAuth2AuthorizationURL($arrayAuthorization);
			$arrayQuery = array();
			parse_str(parse_url($strURL,PHP_URL_QUERY),$arrayQuery);
			$arrayExpected = array
			(
				"tenant" => "example",
				"response_type" => "code",
				"client_id" => $arrayAuthorization["client_id"],
				"redirect_uri" => $arrayAuthorization["redirect_uri"],
				"state" => $arrayAuthorization["state"],
				"code_challenge" => $strChallenge,
				"code_challenge_method" => "S256",
				"scope" => "read write",
				"audience" => "https://api.example/",
				"prompt" => "consent"
			);
			$this->CheckValue("Authorization parameters",$arrayQuery,$arrayExpected);
			$this->CheckValue("No verifier disclosure",strpos($strURL,$strVerifier),false);
			$arrayRequired = array("endpoint","client_id","redirect_uri","state","code_verifier");
			foreach ($arrayRequired as $strName)
			{
				$arrayInput = $arrayAuthorization;
				unset($arrayInput[$strName]);
				$this->CheckValue("Missing authorization ".$strName,OAuth2AuthorizationURL($arrayInput),false);
			}

			$arrayToken = array
			(
				"endpoint" => "https://provider.example/token?tenant=example",
				"client_id" => "client + &",
				"grant_type" => "authorization_code",
				"code" => "code+&=",
				"redirect_uri" => $arrayAuthorization["redirect_uri"],
				"code_verifier" => $strVerifier,
				"parameters" => array("audience" => "https://api.example/")
			);
			$arrayRequest = OAuth2RequestOptions($arrayToken);
			$arrayBody = array();
			parse_str($arrayRequest["body"],$arrayBody);
			$this->CheckValue("Authorization code",$arrayBody["code"],"code+&=");
			$this->CheckValue("PKCE verifier",$arrayBody["code_verifier"],$strVerifier);
			$this->CheckValue("Public client ID",$arrayBody["client_id"],$arrayToken["client_id"]);
			$this->CheckValue("Provider token parameter",$arrayBody["audience"],"https://api.example/");
			$this->CheckValue("POST",$arrayRequest["mode"],"post");
			$this->CheckValue("Verified TLS",$arrayRequest["verifytls"],true);
			$this->CheckValue("Read status",$arrayRequest["headersinoutput"],true);
			$this->CheckValue("Bounded timeout",$arrayRequest["timeout"],60);
			$this->CheckValue("HttpRequest compatibility",is_array(HttpRequestOptions($arrayRequest)),true);
			$this->CheckValue("Form encoding",$arrayRequest["headers"]["Content-Type"],"application/x-www-form-urlencoded");

			$arrayCredentials = array
			(
				"endpoint" => "https://provider.example/token",
				"client_id" => "id: +",
				"client_secret" => "secret:& +",
				"auth_method" => "client_secret_basic",
				"grant_type" => "client_credentials",
				"scope" => "read write",
				"timeout" => 15
			);
			$arrayRequest = OAuth2RequestOptions($arrayCredentials);
			$this->CheckValue("Basic escaped credentials",$arrayRequest["headers"]["Authorization"],"Basic ".base64_encode("id%3A+%2B:secret%3A%26+%2B"));
			$this->CheckValue("Credentials excluded from body",$arrayRequest["body"],"grant_type=client_credentials&scope=read+write");
			$this->CheckValue("Explicit timeout",$arrayRequest["timeout"],15);
			$arrayCredentials["auth_method"] = "client_secret_post";
			$arrayRequest = OAuth2RequestOptions($arrayCredentials);
			parse_str($arrayRequest["body"],$arrayBody);
			$this->CheckValue("Post secret",$arrayBody["client_secret"],$arrayCredentials["client_secret"]);
			$this->CheckValue("Single auth method",isset($arrayRequest["headers"]["Authorization"]),false);
			$arrayCredentials["client_secret"] = "0";
			$this->CheckValue("Nonempty zero secret",is_array(OAuth2RequestOptions($arrayCredentials)),true);

			$arrayRefresh = array
			(
				"endpoint" => "https://provider.example/token",
				"client_id" => "client",
				"grant_type" => "refresh_token",
				"refresh_token" => "refresh+&",
				"scope" => "read"
			);
			$arrayRequest = OAuth2RequestOptions($arrayRefresh);
			$this->CheckValue("Refresh form",$arrayRequest["body"],"client_id=client&grant_type=refresh_token&refresh_token=refresh%2B%26&scope=read");
			$arrayRevoke = array
			(
				"endpoint" => "https://provider.example/revoke",
				"client_id" => "client",
				"token" => "refresh+&",
				"token_type_hint" => "refresh_token"
			);
			$arrayRequest = OAuth2RequestOptions($arrayRevoke,true);
			$this->CheckValue("Revocation form",$arrayRequest["body"],"client_id=client&token=refresh%2B%26&token_type_hint=refresh_token");
			unset($arrayRevoke["token_type_hint"]);
			$this->CheckValue("Optional revocation hint",is_array(OAuth2RequestOptions($arrayRevoke,true)),true);
			$arrayRevoke["token_type_hint"] = "invalid";
			$this->CheckValue("Invalid revocation hint",OAuth2RequestOptions($arrayRevoke,true),false);

			$arrayInvalidEndpoints = array
			(
				"http://provider.example/token","ftp://provider.example/token",
				"https://user:pass@provider.example/token","https://provider.example/token#fragment",
				"https://provider.example/token\r\nInjected: yes",
				"https://provider.example/token?client_id=other",
				"https://provider.example/token?%63ode=other",
				"https://provider.example/token?audience=other","invalid"
			);
			foreach ($arrayInvalidEndpoints as $strEndpoint)
			{
				$arrayInput = $arrayToken;
				$arrayInput["endpoint"] = $strEndpoint;
				$this->CheckValue("Invalid token endpoint",OAuth2RequestOptions($arrayInput),false);
				$arrayInput = $arrayAuthorization;
				$arrayInput["endpoint"] = $strEndpoint;
				$this->CheckValue("Invalid authorization endpoint",OAuth2AuthorizationURL($arrayInput),false);
			}
			$arrayInvalidOptions = array
			(
				array("grant_type" => "password"),array("grant_type" => array()),
				array("code" => ""),array("code_verifier" => "short"),
				array("client_id" => null),array("scope" => array()),
				array("client_secret" => "unused"),array("auth_method" => "unknown"),
				array("auth_method" => "client_secret_basic"),
				array("timeout" => 0),array("timeout" => -1),array("timeout" => "10"),
				array("parameters" => null),array("parameters" => array("nested" => array())),
				array("parameters" => array("grant_type" => "password")),
				array("verifytls" => false),array("unexpected" => "value")
			);
			foreach ($arrayInvalidOptions as $arrayInvalid)
			{
				$this->CheckValue("Invalid request options",OAuth2RequestOptions(array_merge($arrayToken,$arrayInvalid)),false);
			}
			$arrayInput = $arrayCredentials;
			unset($arrayInput["client_secret"]);
			$arrayInput["auth_method"] = "none";
			$this->CheckValue("Client credentials requires authentication",OAuth2RequestOptions($arrayInput),false);
			$arrayReserved = OAuth2ReservedParameters();
			foreach ($arrayReserved as $strName)
			{
				$arrayInput = $arrayAuthorization;
				$arrayInput["parameters"] = array($strName => "override");
				$this->CheckValue("Protected authorization field ".$strName,OAuth2AuthorizationURL($arrayInput),false);
			}
			$this->CheckValue("Invalid token call",OAuth2TokenRequest(array())["error"],"invalid_request");
			$this->CheckValue("Invalid revoke call",OAuth2RevokeToken(null)["error"],"invalid_request");

			$strOK = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
			$strJSON = '{"access_token":"access","token_type":"Bearer","expires_in":3600,"refresh_token":"rotated","scope":"read","custom":42}';
			$this->CheckResponse("Token success",$strOK.$strJSON,"");
			$strCreated = "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n";
			$this->CheckResponse("Saxo token created",$strCreated.$strJSON,"",201);
			$arrayCreated = OAuth2ParseResponse($strCreated.$strJSON);
			$this->CheckValue("Created tokens preserved",$arrayCreated["data"],JsonDecode($strJSON));
			$this->CheckResponse("Created error rejected",$strCreated.'{"error":"invalid_grant"}',"invalid_grant",201);
			$this->CheckResponse("Created invalid body rejected",$strCreated.'{}',"invalid_response",201);
			$this->CheckResponse("Empty token success rejected","HTTP/1.1 204 No Content\r\n\r\n","invalid_response",204);
			$this->CheckResponse("Revocation still requires 200",$strCreated.$strJSON,"http_error",201,true);
			$arrayResult = OAuth2ParseResponse($strOK.$strJSON);
			$this->CheckValue("Preserve rotation",$arrayResult["data"]["refresh_token"],"rotated");
			$this->CheckValue("Preserve provider fields",$arrayResult["data"]["custom"],42);
			$this->CheckResponse("Interim response","HTTP/1.1 100 Continue\r\n\r\n".$strOK.$strJSON,"");
			$this->CheckResponse("Proxy CONNECT","HTTP/1.1 200 Connection established\r\n\r\n".$strOK.$strJSON,"");
			$this->CheckResponse("HTTP2","HTTP/2 200\r\n\r\n".$strJSON,"");
			$this->CheckResponse("Transport failure",false,"transport_error",0);
			$this->CheckResponse("Malformed HTTP","invalid","invalid_response",0);
			$this->CheckResponse("Missing header separator","HTTP/1.1 200 OK\r\n","invalid_response",0);
			$this->CheckResponse("Redirect","HTTP/1.1 302 Found\r\nLocation: https://other.example/\r\n\r\n".$strJSON,"http_error",302);
			$this->CheckResponse("Server error","HTTP/1.1 503 Unavailable\r\n\r\n<html>error</html>","http_error",503);
			$this->CheckResponse("Provider error",'HTTP/1.1 400 Bad Request'."\r\n\r\n".'{"error":"invalid_grant","error_description":"Expired"}',"invalid_grant",400);
			$this->CheckResponse("Error at status 200",$strOK.'{"error":"invalid_client"}',"invalid_client");
			$arrayResult = OAuth2ParseResponse($strOK.'{"access_token":"must-not-leak","token_type":"Bearer","expires_in":"3600"}');
			$this->CheckValue("Response validation reason",$arrayResult["reason"],"invalid_expires_in");
			$this->CheckValue("Invalid response data withheld",$arrayResult["data"],array());
			$arrayResult = OAuth2ParseResponse($strOK.'{"access_token":"must-not-leak"}');
			$this->CheckValue("Missing token type reason",$arrayResult["reason"],"invalid_token_type");
			$arrayResult = OAuth2ParseResponse($strOK.'<html>must-not-leak</html>');
			$this->CheckValue("Invalid JSON reason",$arrayResult["reason"],"invalid_json_object");
			$arrayInvalidBodies = array
			(
				"","<html>error</html>","null","[]","{}","{broken",
				'{"access_token":"access"}',
				'{"access_token":false,"token_type":"Bearer"}',
				'{"access_token":"","token_type":"Bearer"}',
				'{"access_token":"access","token_type":""}',
				'{"access_token":"access","token_type":"Bearer","expires_in":-1}',
				'{"access_token":"access","token_type":"Bearer","expires_in":"3600"}',
				'{"access_token":"access","token_type":"Bearer","refresh_token":null}',
				'{"access_token":"access","token_type":"Bearer","scope":[]}',
				'{"error":""}','{"error":false}'
			);
			foreach ($arrayInvalidBodies as $strBody)
			{
				$this->CheckResponse("Invalid token response",$strOK.$strBody,"invalid_response");
			}
			$this->CheckResponse("Empty revocation success",$strOK,"",200,true);
			$this->CheckResponse("Ignore revocation success body",$strOK."ignored","",200,true);
			$this->CheckResponse("Revocation failure","HTTP/1.1 400 Bad Request\r\n\r\n".'{"error":"unsupported_token_type"}',"unsupported_token_type",400,true);
			$this->CheckResponse("Revocation transport failure",false,"transport_error",0,true);
		}
	}
