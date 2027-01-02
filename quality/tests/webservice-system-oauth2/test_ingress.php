<?php

	require_once(GetWDKDir()."webservices/system/oauth2/webservice_oauth2.inc");

	// Run framework parameter validation and OAuth2
	// permissions. Framework authentication is outside this service-specific suite.
	class COAuth2MissingTableDatabase extends CDatabase
	{
		function Query($strSQL)
		{
			return false;
		}

		function GetErrorCode()
		{
			return 1146;
		}

		function GetErrorText()
		{
			return "Table does not exist";
		}
	}

	class COAuth2IngressService extends COAuth2WebService
	{
		public $output = "";
		public $connected = false;
		public $dispatched = false;

		function SendErrorMailToAdmin()
		{
		}

		function DatabaseConnect()
		{
			$this->connected = true;
			$this->m_database = new COAuth2MissingTableDatabase();
			return true;
		}

		function OnCommand($strCommand)
		{
			$this->dispatched = true;
			$this->SetResultValue(true,"ACCEPTED");
		}

		function CommandInstall()
		{
			$this->OnCommand("install");
		}

		function SystemEvent($strSeverity,$strID,$strMessage,$arrayDetails = array())
		{
		}

		function RenderWebService()
		{
			$this->output = $this->RenderWebServiceJSON();
		}
	}

	class CTest extends CUnitTest
	{
		function __construct()
		{
			parent::__construct("OAuth2 command permissions, framework integration and secret suppression (offline)");
		}

		function Check($strName,$vActual,$vExpected)
		{
			if ($vActual !== $vExpected)
			{
				$this->Trace("FAILED: ".$strName." actual=".var_export($vActual,true)." expected=".var_export($vExpected,true));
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
				"oauth2_clients" => "service",
				"oauth2_principal" => "app",
				"access" => "public", // Framework authentication is tested separately.
				"service_oauth2_provider" => "test",
				"service_oauth2_client_id" => "test-client",
				"service_oauth2_client_secret" => "private-client-secret",
				"service_oauth2_token_url" => "https://provider.example/token",
				"service_oauth2_grant_type" => "client_credentials",
				"service_oauth2_auth_method" => "client_secret_basic",
				"app_oauth2_principal_commands" => "gettoken,exchange,status,refresh",
				"app_oauth2_principal_clients" => "service",
				"app_oauth2_principal_context_types" => "USER",
				"app_oauth2_principal_context_ids" => "42",
				"app_oauth2_principal_connections" => "primary",
				"scheduler_oauth2_principal_scheduler" => "1",
				"scheduler_oauth2_principal_commands" => "refresh",
				"scheduler_oauth2_principal_clients" => "*",
				"scheduler_oauth2_principal_context_types" => "*",
				"scheduler_oauth2_principal_context_ids" => "*",
				"scheduler_oauth2_principal_connections" => "*",
				"check_unintendedoutput" => false,
				"webservices" => array(),"admin_email" => ""
			);
		}

		function Request($arrayParams,$strMethod = "POST",$strQuery = "",$arrayOverrides = array())
		{
			$arrayGlobals = array();
			$arrayNames = array("_SERVER","_GET","_POST","_REQUEST","_COOKIE");
			foreach ($arrayNames as $strName)
			{
				$arrayGlobals[$strName] = ArrayGetValue($GLOBALS,$strName);
			}
			$_GET = array();
			$_POST = array();
			$_SERVER["SERVER_NAME"] = "oauth2-test.example";
			$_SERVER["SERVER_ADDR"] = "127.0.0.1";
			$_SERVER["REMOTE_ADDR"] = "127.0.0.1";
			$_SERVER["HTTPS"] = "on";
			$_SERVER["REQUEST_METHOD"] = $strMethod;
			$_SERVER["QUERY_STRING"] = $strQuery;
			$_SERVER["REQUEST_URI"] = "/webservices/system/oauth2/";
			if ($strQuery !== "")
			{
				$_SERVER["REQUEST_URI"] .= "?".$strQuery;
			}
			$service = new COAuth2IngressService
			(
				GetWDKDir()."webservices/system/oauth2/","/webservices/system/oauth2/",
				array_merge($this->Config(),$arrayOverrides),$arrayParams
			);
			foreach ($arrayNames as $strName)
			{
				$GLOBALS[$strName] = $arrayGlobals[$strName];
			}
			return $service;
		}

		function CheckEntityAndObfuscation($service)
		{
			$arrayEntity = GetEntityDefinitionOAuth2Token();
			$definitions = new CEntityDefinitions();
			$definitions->SetEntityDefinitions(array("oauth2token" => $arrayEntity));
			$arrayErrors = array();
			$this->Check("entity valid for webservice",$definitions->CheckEntityDefinitions($arrayErrors,ENTITYDEF_WEBSERVICE),true);
			$this->Check("entity valid for future module",$definitions->CheckEntityDefinitions($arrayErrors,ENTITYDEF_MODULE),true);
			$this->Check("payload excluded from generic get",$arrayEntity["attributes"]["payload"]["excludefromget"],true);
			$this->Check("generic lifecycle bypass disabled",$arrayEntity["webservice"]["commands"],array());
			$entity = new CEntity($service,"oauth2token",$arrayEntity);
			$strSQL = $entity->MakeSQL_CreateTable();
			$this->Check("entity creates transactional table",strpos($strSQL,"ENGINE=InnoDB") !== false,true);
			$this->Check("entity identity is case sensitive",strpos($strSQL,"COLLATE=utf8mb4_bin") !== false,true);
			$this->Check("entity creates due index",strpos($strSQL,'KEY `REFRESH_DUE` (`STATUS`, `NEXT_REFRESH`)') !== false,true);
			$this->Check("entity creates identity constraint",strpos($strSQL,'UNIQUE KEY `CONNECTION_IDENTITY`') !== false,true);
			unset($arrayEntity["dbengine"],$arrayEntity["dbcharset"],$arrayEntity["dbcollation"]);
			$entity = new CEntity($service,"oauth2token",$arrayEntity);
			$this->Check("legacy entity storage defaults preserved",strpos($entity->MakeSQL_CreateTable(),"ENGINE=MyISAM DEFAULT CHARSET=utf8;") !== false,true);
			$arrayEntity["dbengine"] = "InnoDB; invalid";
			$definitions->SetEntityDefinitions(array("oauth2token" => $arrayEntity));
			$this->Check("invalid storage setting rejected",$definitions->CheckEntityDefinitions($arrayErrors,ENTITYDEF_WEBSERVICE),false);
			$arrayEntity = GetEntityDefinitionOAuth2Token();
			$arrayEntity["indices"]["broken"] = array("missing");
			$definitions->SetEntityDefinitions(array("oauth2token" => $arrayEntity));
			$this->Check("invalid index field rejected",$definitions->CheckEntityDefinitions($arrayErrors,ENTITYDEF_WEBSERVICE),false);

			$arrayConfig = array("GOOGLEDRIVE_OAUTH2_CLIENT_ID" => "id","GOOGLEDRIVE_OAUTH2_CLIENT_SECRET" => "secret","OTHER_OAUTH2_CLIENT_ID" => "other");
			$this->Check("uppercase client prefix extraction",OAuth2ClientConfig($arrayConfig,"googledrive"),array("client_id" => "id","client_secret" => "secret"));
			$this->Check("unknown client extraction is empty",OAuth2ClientConfig($arrayConfig,"absent"),array());
			$this->Check("principal extraction does not authenticate",OAuth2PrincipalConfig(array("APP_OAUTH2_PRINCIPAL_COMMANDS" => "status"),"app"),array("commands" => "status"));

			$arraySecrets = array
			(
				"GOOGLEDRIVE_OAUTH2_CLIENT_SECRET" => "secret-one","ACCESS_TOKEN" => "secret-two",
				"Refresh_Token" => "secret-three","CODE" => "secret-four",
				"STATE" => "secret-five","code_verifier" => "secret-six",
				"OAUTH2_ENCRYPTION_KEY" => "secret-seven","PAYLOAD" => "secret-eight",
				"status" => "active",
				"GOOGLEDRIVE_OAUTH2_TOKEN_PARAMETERS" => '{"provider_specific_secret":"secret-ten"}'
			);
			$arrayExpected = array_fill_keys(array_keys($arraySecrets),"*");
			$arrayExpected["status"] = "active";
			$this->Check("shared array obfuscation",$service->ObfuscateTraceValue($arraySecrets),$arrayExpected);
			$this->Check("shared nested JSON obfuscation",JsonDecode($service->ObfuscateTraceValue(JsonEncode(array("RESULT" => $arraySecrets)))),array("RESULT" => $arrayExpected));
			$this->Check("shared XML obfuscation",$service->ObfuscateTraceValue('<RESULT><ACCESS_TOKEN>secret-two</ACCESS_TOKEN><REFRESH_TOKEN><![CDATA[secret-three]]></REFRESH_TOKEN><STATUS>active</STATUS></RESULT>'),'<RESULT><ACCESS_TOKEN>*</ACCESS_TOKEN><REFRESH_TOKEN>*</REFRESH_TOKEN><STATUS>active</STATUS></RESULT>');
			$this->Check("shared URL obfuscation",$service->ObfuscateTraceValue("https://example.test/?c%6fde=secret-four&state=secret-five&command=exchange"),"https://example.test/?c%6fde=*&state=*&command=exchange");
			$this->Check("obfuscation leaves application data intact",$arraySecrets["ACCESS_TOKEN"],"secret-two");
			$consumer = new CWebServiceConsumerWebApplication($service);
			$consumer->Trace(JsonEncode(array("RESULT" => $arraySecrets)));
			$service->TraceInsecure($arraySecrets);
			$this->Check("consumer still produces useful traces",strpos($service->GetTraceLog(),"active") !== false,true);
			$this->Check("consumer does not expose serialized tokens",strpos($service->GetTraceLog(),"secret-two"),false);
			$this->Check("insecure diagnostic path still obfuscates",strpos($service->GetTraceLog(),"secret-one"),false);
		}
		function OnTest()
		{
			parent::OnTest();
			$this->SetResult(true);
			$arrayParams = array
			(
				"command" => "gettoken","client" => "service","context_type" => "USER",
				"context_id" => "42","connection_name" => "primary"
			);
			$service = $this->Request($arrayParams);
			$this->Check("authorized request",$service->GetError(),"");
			$this->Check("authorized request dispatched",$service->dispatched,true);
			$this->CheckEntityAndObfuscation($service);
			$this->Check("no request echo",strpos($service->output,'"REQUEST"'),false);
			$arrayBad = $arrayParams;
			$arrayBad["context_id"] = "43";
			$service = $this->Request($arrayBad);
			$this->Check("other owner's token denied",$service->GetError(),"OAUTH2_ACCESS_DENIED");
			$this->Check("denied owner no database",$service->connected,false);
			$arrayBad = $arrayParams;
			unset($arrayBad["context_id"]);
			$service = $this->Request($arrayBad);
			$this->Check("partial identity rejected",$service->GetError(),"OAUTH2_IDENTITY_REQUIRED");
			$service = $this->Request($arrayParams,"GET");
			$this->Check("GET accepted",$service->GetError(),"");
			$service = $this->Request($arrayParams,"POST","code=private-authorization-code");
			$this->Check("query string accepted",$service->GetError(),"");
			$this->Check("query secret not echoed",strpos($service->output,"private-authorization-code"),false);
			$arrayTrace = $arrayParams;
			$arrayTrace["trace"] = "1";
			$service = $this->Request($arrayTrace,"GET","code=private-authorization-code");
			$this->Check("traced GET request succeeds",$service->GetError(),"");
			$this->Check("config client secret is obfuscated",strpos($service->output,"private-client-secret"),false);
			$this->Check("traced request URL is obfuscated",strpos($service->output,"private-authorization-code"),false);
			$this->Check("ordinary trace remains available",strpos($service->output,'"TRACE"') !== false,true);
			$arrayTrace = $arrayParams;
			$arrayTrace["command"] = "exchange";
			$arrayTrace["trace"] = "1";
			$arrayTrace["code"] = "private-authorization-code";
			$arrayTrace["state"] = "invalid!state";
			$service = $this->Request($arrayTrace);
			$this->Check("bad parameter rejected",$service->GetError(),"PARAMETER_CHECK_FAILED");
			$this->Check("bad parameter no secret trace",strpos($service->output,"private-authorization-code"),false);
			$service = $this->Request(array("command" => "install"));
			$this->Check("install uses framework permissions",$service->dispatched,true);
			$service = $this->Request(array("command" => "install"),"POST","",array("oauth2_principal" => ""));
			$this->Check("install needs no OAuth principal",$service->dispatched,true);
			$service = $this->Request(array("command" => "refresh"));
			$this->Check("application cannot batch refresh",$service->GetError(),"OAUTH2_ACCESS_DENIED");
			$service = $this->Request(array("command" => "refresh","batch_size" => "5"),"POST","",array("oauth2_scheduler_principal" => "scheduler"));
			$this->Check("scheduler can batch refresh",$service->GetError(),"");
			$this->Check("scheduler batch dispatched",$service->dispatched,true);
			$arrayBad = $arrayParams;
			$service = $this->Request($arrayParams,"POST","",array("oauth2_encryption_key" => ""));
			$this->Check("missing encryption key rejected",$service->GetError(),"OAUTH2_ENCRYPTION_KEY_REQUIRED");
			$this->Check("no database without encryption key",$service->connected,false);
			$service = $this->Request(array("command" => "selfcheck"),"GET","",array("oauth2_principal" => "","oauth2_clients" => "","oauth2_encryption_key" => ""));
			$this->Check("selfcheck reports missing table before OAuth config",$service->GetError(),"DATABASE_INSTALL_REQUIRED");
			$this->Check("selfcheck needs no OAuth principal",$service->connected,true);
			$service = $this->Request(array("command" => "help"),"GET","",array("oauth2_principal" => "","oauth2_clients" => ""));
			$this->Check("help needs no OAuth principal",$service->GetError(),"");
			$this->Check("help needs no database",$service->connected,false);
			$this->Check("framework CSV format retained",in_array("csv",$service->OnGetSupportedFormats(),true),true);
		}
	}
