<?php

	require_once(GetWDKDir()."webservices/system/oauth2/webservice_oauth2.inc");

	// In-memory persistence and provider transport. Tests exercise the actual
	// lifecycle methods and encryption, without a database or external accounts.
	class COAuth2TestService extends COAuth2WebService
	{
		public $store;
		public $responses = array();
		public $requests = array();
		public $events = array();
		public $duringRequest = null;
		public $failSave = false;

		function __construct($arrayConfig,$arrayClient,$store = null)
		{
			$this->m_arrayConfig = $arrayConfig;
			$this->m_entityDef = new CEntityDefinitions();
			$this->m_entityDef->SetEntityDefinitions(array("oauth2token" => GetEntityDefinitionOAuth2Token()));
			$this->m_arrayClients = array("demo" => $arrayClient);
			$this->m_arrayPrincipal = OAuth2PreparePrincipalConfig($arrayConfig,"app");
			$this->m_nStarted = time();
			$this->SetError("",true);
			$this->SetResultArray(array());
			$this->SetAllParams(array());
			if ($store === null)
			{
				$store = new stdClass();
				$store->rows = array();
				$store->locks = array();
			}
			$this->store = $store;
		}

		function Trace($value)
		{
		}

		function Run($strCommand,$arrayIdentity,$arrayExtra = array())
		{
			$this->SetError("",true);
			$this->SetResultArray(array());
			$this->SetAllParams(array_merge(array
			(
				"command" => $strCommand,"client" => $arrayIdentity["CLIENT"],
				"context_type" => $arrayIdentity["CONTEXT_TYPE"],"context_id" => $arrayIdentity["CONTEXT_ID"],
				"connection_name" => $arrayIdentity["CONNECTION_NAME"]
			),$arrayExtra));
			return $this->ProcessConnection($arrayIdentity,$strCommand);
		}

		function SetPrincipal($arrayPrincipal)
		{
			$this->m_arrayPrincipal = $arrayPrincipal;
		}

		function SetClient($arrayClient)
		{
			$this->m_arrayClients["demo"] = $arrayClient;
		}

		function DatabaseQuery($strSQL)
		{
			if (strpos($strSQL,"DELETE") === 0)
			{
				$strKey = COAuth2WebService::OAuth2ConnectionKey($this->GetIdentity());
				unset($this->store->rows[$strKey]);
			}
			return true;
		}

		function ReadConnection($strKey)
		{
			if (!isset($this->store->rows[$strKey]))
			{
				return array();
			}
			return $this->store->rows[$strKey];
		}

		function SaveConnection(&$arrayRow,$arrayFields)
		{
			if ($this->failSave)
			{
				$this->SetError("DATABASE_QUERY_FAILED");
				return false;
			}
			$arrayRow = array_merge($arrayRow,$arrayFields);
			$this->store->rows[$arrayRow["CONNECTION_KEY"]] = $arrayRow;
			return true;
		}

		function LockConnection($strKey)
		{
			if (isset($this->store->locks[$strKey]))
			{
				return false;
			}
			$this->store->locks[$strKey] = true;
			return $strKey;
		}

		function ReleaseConnection($strLock)
		{
			unset($this->store->locks[$strLock]);
			return true;
		}

		function RequestProvider($arrayOptions,$bRevoke = false)
		{
			$this->requests[] = $arrayOptions;
			if ($this->duringRequest !== null)
			{
				call_user_func($this->duringRequest);
			}
			if (count($this->responses) === 0)
			{
				return OAuth2Result("transport_error");
			}
			return array_shift($this->responses);
		}

		function CanRequest($arrayRow)
		{
			foreach ($this->store->rows as $arrayOther)
			{
				if ($arrayOther["PROVIDER"] === $arrayRow["PROVIDER"])
				{
					if ($arrayOther["RETRY_AFTER"] > time())
					{
						return false;
					}
				}
			}
			return true;
		}

		function ApplyProviderCooldown(&$arrayRow,$arrayClient,$arrayResponse)
		{
			$nDelay = (int)ArrayGetValue($arrayResponse,"retry_after");
			if ($arrayResponse["statuscode"] === 429)
			{
				$nDelay = max($nDelay,$arrayClient["retry_base"]);
			}
			if ($nDelay > 0)
			{
				foreach ($this->store->rows as &$arrayOther)
				{
					if ($arrayOther["PROVIDER"] === $arrayRow["PROVIDER"])
					{
						$arrayOther["RETRY_AFTER"] = time()+$nDelay;
					}
				}
				$arrayRow["RETRY_AFTER"] = time()+$nDelay;
			}
			return true;
		}

		function SystemLog($strSeverity,$strID,$strMessage,$arrayDetails = array())
		{
			$this->events[] = array($strSeverity,$strID,$strMessage,$arrayDetails);
		}
	}

	class CTest extends CUnitTest
	{
		function __construct()
		{
			parent::__construct("OAuth2 connection lifecycle, permissions, rotation and retries (offline)");
		}

		function Check($strName,$vActual,$vExpected)
		{
			if ($vActual !== $vExpected)
			{
				$this->Trace("FAILED: ".$strName);
				$this->SetResult(false);
				return;
			}
			$this->Trace("PASSED: ".$strName);
		}

		function Config()
		{
			return array
			(
				"oauth2_encryption_key" => str_repeat("test-only-key-",4),
				"oauth2_clients" => "demo",
				"demo_oauth2_provider" => "example",
				"demo_oauth2_client_id" => "test-client",
				"demo_oauth2_client_secret" => "test-secret",
				"demo_oauth2_authorization_url" => "https://provider.example/authorize",
				"demo_oauth2_token_url" => "https://provider.example/token",
				"demo_oauth2_revocation_url" => "https://provider.example/revoke",
				"demo_oauth2_redirect_urls" => "https://application.example/callback",
				"demo_oauth2_grant_type" => "authorization_code",
				"demo_oauth2_auth_method" => "client_secret_basic",
				"demo_oauth2_scopes" => "read offline_access",
				"app_oauth2_principal_commands" => "authorize,exchange,gettoken,refresh,status,revoke,delete",
				"app_oauth2_principal_clients" => "demo",
				"app_oauth2_principal_context_types" => "APP,USER",
				"app_oauth2_principal_context_ids" => "billing,42",
				"app_oauth2_principal_connections" => "primary,secondary"
			);
		}

		function Success($strAccess,$strRefresh = "")
		{
			$arrayData = array("access_token" => $strAccess,"token_type" => "Bearer","expires_in" => 3600);
			if ($strRefresh !== "")
			{
				$arrayData["refresh_token"] = $strRefresh;
			}
			return OAuth2Result("",200,$arrayData);
		}

		function OnTest()
		{
			parent::OnTest();
			$this->SetResult(true);
			$arrayConfig = $this->Config();
			$arrayClient = OAuth2PrepareClientConfig($arrayConfig,"demo");
			$this->Check("assemble client",is_array($arrayClient),true);
			$this->Check("refresh default",$arrayClient["refresh_advance"],300);
			$this->Check("unknown client",OAuth2PrepareClientConfig($arrayConfig,"other"),false);
			$arrayInvalid = $arrayConfig;
			$arrayInvalid["demo_oauth2_token_parameters"] = '{"client_secret":"override"}';
			$this->Check("reject reserved provider parameters",OAuth2PrepareClientConfig($arrayInvalid,"demo"),false);
			$arrayInvalid = $arrayConfig;
			$arrayInvalid["demo_oauth2_token_url"] = "http://provider.example/token";
			$this->Check("reject insecure endpoint",OAuth2PrepareClientConfig($arrayInvalid,"demo"),false);
			$arrayInvalid = $arrayConfig;
			$arrayInvalid["demo_oauth2_timeout"] = "0";
			$this->Check("reject zero timeout",OAuth2PrepareClientConfig($arrayInvalid,"demo"),false);
			$arrayInvalid["demo_oauth2_timeout"] = "2seconds";
			$this->Check("reject malformed timeout",OAuth2PrepareClientConfig($arrayInvalid,"demo"),false);
			$arrayPrincipal = OAuth2PreparePrincipalConfig($arrayConfig,"app");
			$this->Check("unknown principal",OAuth2PreparePrincipalConfig($arrayConfig,"wrong"),false);
			$arrayIdentity = array("CLIENT" => "demo","CONTEXT_TYPE" => "APP","CONTEXT_ID" => "billing","CONNECTION_NAME" => "primary");
			$this->Check("external owner allowed",COAuth2WebService::OAuth2Permission($arrayPrincipal,"gettoken",$arrayIdentity),true);
			$arrayUser = $arrayIdentity;
			$arrayUser["CONTEXT_TYPE"] = "USER";
			$arrayUser["CONTEXT_ID"] = "42";
			$this->Check("USER context without user service",COAuth2WebService::OAuth2Permission($arrayPrincipal,"gettoken",$arrayUser),true);
			$arrayOther = $arrayUser;
			$arrayOther["CONTEXT_ID"] = "43";
			$this->Check("other owner denied",COAuth2WebService::OAuth2Permission($arrayPrincipal,"gettoken",$arrayOther),false);
			$this->Check("install denied",COAuth2WebService::OAuth2Permission($arrayPrincipal,"install",$arrayIdentity),false);
			$this->Check("identity incorporates owner",COAuth2WebService::OAuth2ConnectionKey($arrayUser) === COAuth2WebService::OAuth2ConnectionKey($arrayOther),false);
			$this->Check("backoff first",COAuth2WebService::OAuth2RetryDelay($arrayClient,1),30);
			$this->Check("backoff second",COAuth2WebService::OAuth2RetryDelay($arrayClient,2),60);
			$this->Check("backoff capped",COAuth2WebService::OAuth2RetryDelay($arrayClient,100),3600);
			$this->Check("rate limit overrides cap",COAuth2WebService::OAuth2RetryDelay($arrayClient,2,7200),7200);
			$this->Check("retry seconds",COAuth2WebService::OAuth2RetryAfter("HTTP/1.1 429 Too Many Requests\r\nretry-after: 120",1000),120);
			$this->Check("retry date",COAuth2WebService::OAuth2RetryAfter("Retry-After: Thu, 01 Jan 1970 00:20:00 GMT",1000),200);
			$this->Check("untrusted error sanitized",COAuth2WebService::OAuth2FailureCode(OAuth2Result("secret-token-echo",400)),"provider_error");

			$service = new COAuth2TestService($arrayConfig,$arrayClient);
			$strKey = COAuth2WebService::OAuth2ConnectionKey($arrayIdentity);
			$this->Check("bad redirect",$service->Run("authorize",$arrayIdentity,array("redirect_uri" => "https://attacker.example")),"failed");
			$this->Check("authorize",$service->Run("authorize",$arrayIdentity,array("redirect_uri" => $arrayClient["redirect_urls"][0])),"authorized");
			$arrayAuthorization = $service->GetResultArray();
			$arrayPayload = $service->DecodePayload($service->store->rows[$strKey]);
			$this->Check("encrypted state",strpos($service->store->rows[$strKey]["PAYLOAD"],$arrayAuthorization["STATE"]),false);
			$this->Check("PKCE secret hidden",strpos($arrayAuthorization["AUTHORIZATION_URL"],$arrayPayload["code_verifier"]),false);
			$this->Check("state rejected",$service->Run("exchange",$arrayIdentity,array("state" => "wrong","code" => "code")),"failed");
			$this->Check("bad state makes no provider request",count($service->requests),0);
			$this->Check("bad state preserves pending",$service->store->rows[$strKey]["STATUS"],"pending");
			$arrayWrongPrincipal = $arrayPrincipal;
			$arrayWrongPrincipal["name"] = "another-app";
			$service->SetPrincipal($arrayWrongPrincipal);
			$this->Check("state bound to initiating principal",$service->Run("exchange",$arrayIdentity,array("state" => $arrayAuthorization["STATE"],"code" => "code")),"failed");
			$this->Check("principal mismatch makes no request",count($service->requests),0);
			$service->SetPrincipal($arrayPrincipal);
			$service->responses[] = $this->Success("access-one","refresh-one");
			$arrayExchange = array("state" => $arrayAuthorization["STATE"],"code" => "test-code");
			$this->Check("exchange",$service->Run("exchange",$arrayIdentity,$arrayExchange),"refreshed");
			$this->Check("exact redirect sent",$service->requests[0]["redirect_uri"],$arrayClient["redirect_urls"][0]);
			$this->Check("state consumed",$service->Run("exchange",$arrayIdentity,$arrayExchange),"authorization_required");
			$this->Check("replay makes no request",count($service->requests),1);
			$this->Check("encrypted access token",strpos($service->store->rows[$strKey]["PAYLOAD"],"access-one"),false);
			$this->Check("encrypted refresh token",strpos($service->store->rows[$strKey]["PAYLOAD"],"refresh-one"),false);
			$this->Check("get cached unexpired token",$service->Run("gettoken",$arrayIdentity),"token");
			$this->Check("gettoken only returns access token",isset($service->GetResultArray()["REFRESH_TOKEN"]),false);
			$this->Check("no remote call while fresh",count($service->requests),1);
			$this->Check("status",$service->Run("status",$arrayIdentity),"status");
			$this->Check("no payload in status",isset($service->GetResultArray()["PAYLOAD"]),false);

			$otherWorker = new COAuth2TestService($arrayConfig,$arrayClient,$service->store);
			$strConcurrent = "";
			$service->duringRequest = function() use ($otherWorker,$arrayIdentity,&$strConcurrent)
			{
				$strConcurrent = $otherWorker->Run("refresh",$arrayIdentity);
			};
			$service->responses[] = $this->Success("access-two","refresh-two");
			$this->Check("rotate",$service->Run("refresh",$arrayIdentity),"refreshed");
			$this->Check("concurrent worker blocked",$strConcurrent,"busy");
			$this->Check("concurrent worker does not call provider",count($otherWorker->requests),0);
			$service->duringRequest = null;
			$this->Check("lock released",count($service->store->locks),0);
			$arrayPayload = $service->DecodePayload($service->store->rows[$strKey]);
			$this->Check("rotated refresh committed",$arrayPayload["refresh_token"],"refresh-two");
			$service->responses[] = $this->Success("access-three");
			$this->Check("refresh without refresh token",$service->Run("refresh",$arrayIdentity),"refreshed");
			$arrayPayload = $service->DecodePayload($service->store->rows[$strKey]);
			$this->Check("omitted refresh preserved",$arrayPayload["refresh_token"],"refresh-two");
			$this->Check("rotated refresh used",$service->requests[2]["refresh_token"],"refresh-two");
			$service->store->rows[$strKey]["EXPIRES_AT"] = time()-1;
			$service->responses[] = $this->Success("access-four");
			$this->Check("expired on-demand fallback",$service->Run("gettoken",$arrayIdentity),"token");
			$this->Check("fallback returns new access",$service->GetResultArray()["ACCESS_TOKEN"],"access-four");

			$arrayRate = OAuth2Result("http_error",429);
			$arrayRate["retry_after"] = 7200;
			$service->responses[] = $arrayRate;
			$this->Check("rate limit deferred",$service->Run("refresh",$arrayIdentity),"deferred");
			$this->Check("rate limit retained",$service->store->rows[$strKey]["RETRY_AFTER"] >= time()+7199,true);
			$nRequests = count($service->requests);
			$this->Check("individual refresh honors backoff",$service->Run("refresh",$arrayIdentity),"deferred");
			$this->Check("backoff no remote request",count($service->requests),$nRequests);
			$this->Check("valid token during backoff",$service->Run("gettoken",$arrayIdentity),"token");
			$service->store->rows[$strKey]["EXPIRES_AT"] = time()-1;
			$this->Check("expired token withheld during backoff",$service->Run("gettoken",$arrayIdentity),"deferred");
			$service->store->rows[$strKey]["RETRY_AFTER"] = 0;
			$service->responses[] = OAuth2Result("invalid_grant",400);
			$this->Check("invalid grant requires reauthorization",$service->Run("refresh",$arrayIdentity),"authorization_required");
			$this->Check("permanent failure logged",count($service->events),1);
			$this->Check("permanent failure no schedule",$service->store->rows[$strKey]["NEXT_REFRESH"],0);
			$this->Check("no secrets in failure log",strpos(JsonEncode($service->events),"refresh-two"),false);
			$this->Check("terminal token withheld",$service->Run("gettoken",$arrayIdentity),"authorization_required");
			$service->responses[] = OAuth2Result("",200);
			$service->responses[] = OAuth2Result("",200);
			$this->Check("revoke both tokens",$service->Run("revoke",$arrayIdentity),"revoked");
			$this->Check("revoke clears payload",$service->store->rows[$strKey]["PAYLOAD"],"");
			$this->Check("revoked token withheld",$service->Run("gettoken",$arrayIdentity),"authorization_required");
			$this->Check("delete",$service->Run("delete",$arrayIdentity),"deleted");
			$this->Check("deleted status absent",$service->Run("status",$arrayIdentity),"not_found");

			$arrayHeadless = $arrayClient;
			$arrayHeadless["grant_type"] = "client_credentials";
			$headless = new COAuth2TestService($arrayConfig,$arrayHeadless);
			$headless->responses[] = $this->Success("headless-access");
			$this->Check("headless first acquisition",$headless->Run("gettoken",$arrayIdentity),"token");
			$this->Check("headless grant",$headless->requests[0]["grant_type"],"client_credentials");
			$headless->store->rows[$strKey]["STATUS"] = "refreshing";
			$headless->store->rows[$strKey]["NEXT_REFRESH"] = time()-1;
			$headless->responses[] = $this->Success("headless-recovered");
			$this->Check("headless crash can reacquire",$headless->Run("gettoken",$arrayIdentity),"token");
			$headless->responses[] = OAuth2Result("server_error",503);
			$this->Check("transient error retried",$headless->Run("refresh",$arrayIdentity),"deferred");
			$this->Check("retry state",$headless->store->rows[$strKey]["STATUS"],"retry");
			$headless->store->rows[$strKey]["RETRY_AFTER"] = 0;
			$headless->store->rows[$strKey]["FAILURE_COUNT"] = 7;
			$headless->responses[] = OAuth2Result("server_error",503);
			$this->Check("retry exhaustion permanent",$headless->Run("refresh",$arrayIdentity),"failed");
			$this->Check("exhaustion logged",count($headless->events),1);

			$crashed = new COAuth2TestService($arrayConfig,$arrayClient);
			$crashed->Run("authorize",$arrayIdentity,array("redirect_uri" => $arrayClient["redirect_urls"][0]));
			$arrayAuth = $crashed->GetResultArray();
			$crashed->responses[] = $this->Success("crash-access","crash-refresh");
			$crashed->Run("exchange",$arrayIdentity,array("state" => $arrayAuth["STATE"],"code" => "code"));
			$crashed->store->rows[$strKey]["STATUS"] = "refreshing";
			$this->Check("interrupted rotation requires authorization",$crashed->Run("gettoken",$arrayIdentity),"authorization_required");
			$this->Check("old refresh not replayed",count($crashed->requests),1);
			$arraySwapped = $crashed->store->rows[$strKey];
			$arraySwapped["CONNECTION_KEY"] = COAuth2WebService::OAuth2ConnectionKey($arrayUser);
			$this->Check("encrypted payload bound to owner",$crashed->DecodePayload($arraySwapped),false);
			$this->Check("caching disabled",$crashed->IsCacheActive(),false);

			$expired = new COAuth2TestService($arrayConfig,$arrayClient);
			$expired->Run("authorize",$arrayIdentity,array("redirect_uri" => $arrayClient["redirect_urls"][0]));
			$arrayAuth = $expired->GetResultArray();
			$arrayPayload = $expired->DecodePayload($expired->store->rows[$strKey]);
			$arrayPayload["authorization_expires"] = time()-1;
			$expired->store->rows[$strKey]["PAYLOAD"] = $expired->EncodePayload($arrayPayload,$strKey);
			$this->Check("expired authorization state",$expired->Run("exchange",$arrayIdentity,array("state" => $arrayAuth["STATE"],"code" => "code")),"authorization_required");
			$this->Check("expired state makes no request",count($expired->requests),0);

			$saveFailure = new COAuth2TestService($arrayConfig,$arrayHeadless);
			$saveFailure->responses[] = $this->Success("original-access");
			$saveFailure->Run("gettoken",$arrayIdentity);
			$strOriginal = $saveFailure->store->rows[$strKey]["PAYLOAD"];
			$saveFailure->duringRequest = function() use ($saveFailure)
			{
				$saveFailure->failSave = true;
			};
			$saveFailure->responses[] = $this->Success("not-committed-access");
			$this->Check("failed commit reported",$saveFailure->Run("refresh",$arrayIdentity),"failed");
			$this->Check("failed commit preserves complete old payload",$saveFailure->store->rows[$strKey]["PAYLOAD"],$strOriginal);
			$this->Check("failed commit retains in-flight marker",$saveFailure->store->rows[$strKey]["STATUS"],"refreshing");
			$this->Check("failed commit releases lock",count($saveFailure->store->locks),0);
			$this->Check("uncommitted access token not returned",strpos(JsonEncode($saveFailure->GetResultArray()),"not-committed-access"),false);
			$saveFailure->failSave = false;
			$saveFailure->duringRequest = null;
			$arrayChanged = $arrayHeadless;
			$arrayChanged["token_url"] = "https://different-provider.example/token";
			$saveFailure->SetClient($arrayChanged);
			$nRequests = count($saveFailure->requests);
			$this->Check("changed client binding rejected",$saveFailure->Run("gettoken",$arrayIdentity),"authorization_required");
			$this->Check("old credentials not sent to new endpoint",count($saveFailure->requests),$nRequests);
		}
	}
