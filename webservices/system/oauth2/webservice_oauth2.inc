<?php

	require_once(GetWDKDir()."wdk_webservice_database_entity.inc");
	require_once(GetWDKDir()."wdk_oauth2_config.inc");
	require_once(GetWDKDir()."wdk_securedatacontainer.inc");
	require_once(GetWDKDir()."wdk_entity_oauth2token.inc");

	class COAuth2WebService extends CDatabaseEntityWebService
	{
		protected $m_arrayPrincipal = false;
		protected $m_arrayClients = array();
		protected $m_nBatchSize = 20;
		protected $m_nBudget = 40;
		protected $m_nStarted;

		function __construct($strSourceDir,$strServiceDir,$arrayConfig,$arrayParams)
		{
			$arrayConfig["cache_deactivate"] = true;
			$arrayConfig["protocols"] = array("https");
			$arrayConfig["disable_log"] = false;
			$this->m_nStarted = time();
			WebServiceTransportHeader("Cache-Control: no-store, private");
			WebServiceTransportHeader("Pragma: no-cache");
			WebServiceTransportHeader("Referrer-Policy: no-referrer");
			$arrayMeta = array("version" => WDK_VERSION,"author" => "Sascha Wildgrube");
			parent::__construct("system/oauth2",$strSourceDir,$strServiceDir,$arrayMeta,$arrayConfig,$arrayParams,array("oauth2token" => GetEntityDefinitionOAuth2Token()));
		}

		function IsCacheActive()
		{
			return false;
		}

		function SetResultEnvelopeValue($value,$key1,$key2="",$key3="",$key4="",$key5="",$key6="",$key7="")
		{
			if ($key1 === "REQUEST")
			{
				return; // Never echo raw query strings, state or authorization codes.
			}
			return parent::SetResultEnvelopeValue($value,$key1,$key2,$key3,$key4,$key5,$key6,$key7);
		}

		function OnInitParameterDefinition(&$paramDef)
		{
			$strIdentityChars = CHARSET_ALPHANUMERIC."._-:@";
			$paramDef->AddParameterDefinitionString("client",0,64,$strIdentityChars);
			$paramDef->AddParameterDefinitionString("context_type",0,64,$strIdentityChars);
			$paramDef->AddParameterDefinitionString("context_id",0,128,$strIdentityChars);
			$paramDef->AddParameterDefinitionString("connection_name",0,128,$strIdentityChars);
			$paramDef->AddParameterDefinitionString("redirect_uri",0,2048,"");
			$paramDef->AddParameterDefinitionString("code",0,8192,"");
			$paramDef->AddParameterDefinitionString("state",0,128,CHARSET_ALPHANUMERIC."-_");
			$paramDef->AddParameterDefinitionInteger("batch_size",1,1000,true);
			parent::OnInitParameterDefinition($paramDef);
		}

		function OnInitCommandDefinition(&$commandDef)
		{
			$arrayIdentity = array("client","context_type","context_id","connection_name");
			$commandDef->AddCommandDefinition("authorize",array_merge($arrayIdentity,array("redirect_uri")));
			$commandDef->AddCommandDefinition("exchange",array_merge($arrayIdentity,array("code","state")));
			$commandDef->AddCommandDefinition("gettoken",$arrayIdentity);
			$commandDef->AddCommandDefinition("refresh",array_merge($arrayIdentity,array("batch_size")));
			$commandDef->AddCommandDefinition("revoke",$arrayIdentity);
			$commandDef->AddCommandDefinition("delete",$arrayIdentity);
			$commandDef->AddCommandDefinition("status",$arrayIdentity);
			parent::OnInitCommandDefinition($commandDef);
		}

		function GetIdentity()
		{
			return array
			(
				"CLIENT" => $this->GetParam("client"),
				"CONTEXT_TYPE" => $this->GetParam("context_type"),
				"CONTEXT_ID" => $this->GetParam("context_id"),
				"CONNECTION_NAME" => $this->GetParam("connection_name")
			);
		}

		function IsBatch()
		{
			if ($this->GetCommand() !== "refresh")
			{
				return false;
			}
			foreach ($this->GetIdentity() as $strValue)
			{
				if ($strValue !== "")
				{
					return false;
				}
			}
			return true;
		}

		// Override only from trusted application authentication/authorization context.
		// WDK access-code authentication remains entirely in the base webservice.
		function OnGetOAuth2Principal()
		{
			if ($this->IsBatch())
			{
				return $this->GetConfig("oauth2_scheduler_principal");
			}
			return $this->GetConfig("oauth2_principal");
		}

		function OnInit()
		{
			if (!parent::OnInit())
			{
				return false;
			}
			$strCommand = $this->GetCommand();
			// Framework maintenance commands use standard webservice authentication.
			if ($strCommand === "help")
			{
				return true;
			}
			if (in_array($strCommand,array("install","selfcheck"),true))
			{
				return $this->DatabaseConnect();
			}
			$this->m_arrayPrincipal = OAuth2PreparePrincipalConfig($this->GetConfigArray(),$this->OnGetOAuth2Principal());
			if ($this->m_arrayPrincipal === false)
			{
				$this->SetError("OAUTH2_ACCESS_DENIED");
				return false;
			}
			$arrayIdentity = $this->GetIdentity();
			if ($this->IsBatch())
			{
				$bAllowed = $this->m_arrayPrincipal["admin"];
				if (!$bAllowed)
				{
					if ($this->m_arrayPrincipal["scheduler"])
					{
						$bAllowed = in_array("refresh",$this->m_arrayPrincipal["commands"],true);
					}
				}
			}
			else
			{
				$bAllowed = self::OAuth2Permission($this->m_arrayPrincipal,$strCommand,$arrayIdentity);
				if (!in_array($strCommand,array("install","selfcheck","help"),true))
				{
					foreach ($arrayIdentity as $strValue)
					{
						if ($strValue === "")
						{
							$this->SetError("OAUTH2_IDENTITY_REQUIRED");
							return false;
						}
					}
				}
			}
			if (!$bAllowed)
			{
				$this->SetError("OAUTH2_ACCESS_DENIED");
				return false;
			}
			if (!$this->CheckOAuth2Configuration())
			{
				return false;
			}
			return $this->DatabaseConnect();
		}

		function CheckOAuth2Configuration()
		{
			$strCommand = $this->GetCommand();
			$this->m_arrayClients = array();
			$this->m_nBatchSize = OAuth2ConfigNumber($this->GetConfigArray(),"oauth2_batch_size",20,1,1000);
			$this->m_nBudget = OAuth2ConfigNumber($this->GetConfigArray(),"oauth2_budget_seconds",40,1,45);
			if ($this->m_nBatchSize === false)
			{
				$this->SetError("OAUTH2_CONFIG_INVALID");
				return false;
			}
			if ($this->m_nBudget === false)
			{
				$this->SetError("OAUTH2_CONFIG_INVALID");
				return false;
			}
			foreach (OAuth2ConfigList($this->GetConfig("oauth2_clients")) as $strClient)
			{
				$arrayClient = OAuth2PrepareClientConfig($this->GetConfigArray(),$strClient);
				if ($arrayClient === false)
				{
					$this->SetError("OAUTH2_CONFIG_INVALID");
					return false;
				}
				$this->m_arrayClients[$strClient] = $arrayClient;
			}
			if (count($this->m_arrayClients) === 0)
			{
				if (!in_array($strCommand,array("status","delete"),true))
				{
					$this->SetError("OAUTH2_CONFIG_INVALID");
					return false;
				}
			}
			if (!CSecureDataContainer::IsSupported())
			{
				$this->SetError("OAUTH2_ENCRYPTION_UNAVAILABLE");
				return false;
			}
			$strKey = $this->GetConfig("oauth2_encryption_key");
			if (!is_string($strKey))
			{
				$this->SetError("OAUTH2_ENCRYPTION_KEY_REQUIRED");
				return false;
			}
			if (strlen($strKey) < 32)
			{
				$this->SetError("OAUTH2_ENCRYPTION_KEY_REQUIRED");
				return false;
			}
			return true;
		}

		function Condition($strKey)
		{
			return "`CONNECTION_KEY` = ".MakeSQL_Helper_Value($strKey);
		}

		function ReadConnection($strKey)
		{
			if (!$this->DatabaseQuery("SELECT * FROM ".MakeSQL_Helper_Table($this->GetDatabaseTableName("oauth2token"))." WHERE ".$this->Condition($strKey)))
			{
				return false;
			}
			$arrayRows = $this->m_database->GetData();
			if (count($arrayRows) === 0)
			{
				return array();
			}
			return $arrayRows[0];
		}

		function SaveConnection(&$arrayRow,$arrayFields)
		{
			$arrayFields["UPDATED_AT"] = time();
			if (!$this->DatabaseQuery(MakeSQL_Update($this->GetDatabaseTableName("oauth2token"),$arrayFields,$this->Condition($arrayRow["CONNECTION_KEY"]))))
			{
				return false;
			}
			$arrayRow = array_merge($arrayRow,$arrayFields);
			return true;
		}

		function LockConnection($strKey)
		{
			// Connection-scoped MySQL locks survive commits and have no expiring
			// lease that could permit a second refresh during a slow provider call.
			$strNamespace = $this->GetConfig("database_name")."/".$this->GetConfig("database_tablenameprefix")."/".$strKey;
			$strLock = "oauth2:".substr(hash("sha256",$strNamespace),0,56);
			if (!$this->DatabaseQuery("SELECT GET_LOCK(".MakeSQL_Helper_Value($strLock).",0) AS `ACQUIRED`"))
			{
				return false;
			}
			$arrayRows = $this->m_database->GetData();
			if ((string)ArrayGetValue($arrayRows,0,"ACQUIRED") !== "1")
			{
				return false;
			}
			return $strLock;
		}

		function ReleaseConnection($strLock)
		{
			return $this->DatabaseQuery("SELECT RELEASE_LOCK(".MakeSQL_Helper_Value($strLock).")");
		}

		function EncodePayload($arrayPayload,$strKey)
		{
			$container = new CSecureDataContainer();
			$container->SetDataArray($arrayPayload);
			$strPayload = $container->SerializeEncrypt($this->GetConfig("oauth2_encryption_key"),"system/oauth2:".$strKey);
			if ($strPayload === false)
			{
				$this->SetError("OAUTH2_ENCRYPTION_FAILED");
			}
			return $strPayload;
		}

		function DecodePayload($arrayRow)
		{
			if ($arrayRow["PAYLOAD"] === "")
			{
				return array();
			}
			if (!CSecureDataContainer::HasEnvelopePrefix($arrayRow["PAYLOAD"]))
			{
				$this->SetError("OAUTH2_PAYLOAD_INVALID");
				return false;
			}
			$container = new CSecureDataContainer();
			if (!$container->UnserializeDecrypt($arrayRow["PAYLOAD"],$this->GetConfig("oauth2_encryption_key"),"system/oauth2:".$arrayRow["CONNECTION_KEY"]))
			{
				$this->SetError("OAUTH2_PAYLOAD_INVALID");
				return false;
			}
			return $container->GetDataArray();
		}

		function ClientBinding($arrayClient)
		{
			return hash("sha256",JsonEncode(array
			(
				$arrayClient["client_id"],$arrayClient["token_url"],
				$arrayClient["authorization_url"],$arrayClient["grant_type"],$arrayClient["scopes"]
			)));
		}

		function OnCommand($strCommand)
		{
			if (!in_array($strCommand,array("authorize","exchange","gettoken","refresh","revoke","delete","status"),true))
			{
				parent::OnCommand($strCommand);
				return;
			}
			if ($this->IsBatch())
			{
				$this->CommandRefresh();
				return;
			}
			$arrayIdentity = $this->GetIdentity();
			$strOutcome = $this->ProcessConnection($arrayIdentity,$strCommand);
			if ($this->GetError() !== "")
			{
				return;
			}
			if (in_array($strOutcome,array("busy","deferred","authorization_required","failed","not_found","denied"),true))
			{
				$this->SetError("OAUTH2_".strtoupper($strOutcome));
			}
		}

		function ProcessConnection($arrayIdentity,$strCommand)
		{
			if (!self::OAuth2Permission($this->m_arrayPrincipal,$strCommand,$arrayIdentity))
			{
				return "denied";
			}
			$strKey = self::OAuth2ConnectionKey($arrayIdentity);
			$strLock = $this->LockConnection($strKey);
			if ($strLock === false)
			{
				return "busy";
			}
			$strOutcome = $this->ProcessLocked($arrayIdentity,$strKey,$strCommand);
			$this->ReleaseConnection($strLock);
			return $strOutcome;
		}

		function ProcessLocked($arrayIdentity,$strKey,$strCommand)
		{
			$arrayRow = $this->ReadConnection($strKey);
			if ($arrayRow === false)
			{
				return "failed";
			}
			// Deletion and status remain available after removing a client config.
			if ($strCommand === "delete")
			{
				if (!$this->DatabaseQuery(MakeSQL_Delete($this->GetDatabaseTableName("oauth2token"),$this->Condition($strKey))))
				{
					return "failed";
				}
				$this->SetResultValue(true,"DELETED");
				return "deleted";
			}
			if ($strCommand === "status")
			{
				if (count($arrayRow) === 0)
				{
					return "not_found";
				}
				$this->SetResultArray($this->PublicStatus($arrayRow));
				return "status";
			}
			$arrayClient = ArrayGetValue($this->m_arrayClients,$arrayIdentity["CLIENT"]);
			if (!is_array($arrayClient))
			{
				$this->SetError("OAUTH2_CLIENT_UNKNOWN");
				return "failed";
			}
			if (count($arrayRow) === 0)
			{
				$bCreate = ($strCommand === "authorize");
				if ($strCommand === "gettoken")
				{
					$bCreate = ($arrayClient["grant_type"] === "client_credentials");
				}
				if (!$bCreate)
				{
					return "not_found";
				}
				$arrayRow = array_merge($arrayIdentity,array
				(
					"CONNECTION_KEY" => $strKey,"PROVIDER" => $arrayClient["provider"],
					"PAYLOAD" => "","STATUS" => "authorization_required",
					"EXPIRES_AT" => 0,"NEXT_REFRESH" => 0,"LAST_REFRESH" => 0,
					"LAST_ATTEMPT" => 0,"RETRY_AFTER" => 0,"FAILURE_COUNT" => 0,
					"FAILURE_CODE" => "","HTTP_STATUS" => 0,
					"CREATED_AT" => time(),"UPDATED_AT" => time()
				));
				if (!$this->DatabaseQuery(MakeSQL_Insert($this->GetDatabaseTableName("oauth2token"),$arrayRow)))
				{
					return "failed";
				}
			}
			if ($strCommand === "authorize")
			{
				return $this->Authorize($arrayRow,$arrayClient);
			}
			$arrayPayload = $this->DecodePayload($arrayRow);
			if ($arrayPayload === false)
			{
				return "failed";
			}
			if (count($arrayPayload) > 0)
			{
				if (ArrayGetValue($arrayPayload,"binding") !== $this->ClientBinding($arrayClient))
				{
					return $this->PermanentFailure($arrayRow,"client_changed","authorization_required");
				}
			}
			if ($strCommand === "exchange")
			{
				return $this->Exchange($arrayRow,$arrayClient,$arrayPayload);
			}
			if ($strCommand === "revoke")
			{
				return $this->Revoke($arrayRow,$arrayClient,$arrayPayload);
			}
			// A crashed worker may have received a rotated token without committing
			// it. Do not replay an old refresh token or an authorization code.
			if (in_array($arrayRow["STATUS"],array("refreshing","exchanging","revoking"),true))
			{
				if ($arrayClient["grant_type"] !== "client_credentials")
				{
					return $this->PermanentFailure($arrayRow,"interrupted_operation","authorization_required");
				}
			}
			if (in_array($arrayRow["STATUS"],array("revoked","revoking","failed","pending"),true))
			{
				return "authorization_required";
			}
			if ($arrayRow["STATUS"] === "authorization_required")
			{
				if ($arrayClient["grant_type"] !== "client_credentials")
				{
					return "authorization_required";
				}
			}
			$bValid = $this->TokenIsValid($arrayRow,$arrayPayload);
			$bDue = ((int)$arrayRow["NEXT_REFRESH"] > 0);
			if ((int)$arrayRow["NEXT_REFRESH"] > time())
			{
				$bDue = false;
			}
			if ($strCommand === "gettoken")
			{
				if (!$bValid)
				{
					$bDue = true;
				}
			}
			else if (!$this->IsBatch())
			{
				$bDue = true; // Explicit individual refresh, still respects backoff.
			}
			$strOutcome = "skipped";
			if ($bDue)
			{
				$strOutcome = $this->RefreshConnection($arrayRow,$arrayClient,$arrayPayload);
			}
			if ($strCommand === "gettoken")
			{
				if (in_array($arrayRow["STATUS"],array("active","retry"),true))
				{
					if ($this->TokenIsValid($arrayRow,$arrayPayload))
					{
						$this->SetResultArray(array
						(
							"ACCESS_TOKEN" => $arrayPayload["access_token"],
							"TOKEN_TYPE" => $arrayPayload["token_type"],
							"EXPIRES_AT" => (int)$arrayRow["EXPIRES_AT"],
							"SCOPE" => ArrayGetValue($arrayPayload,"scope")
						));
						return "token";
					}
				}
				if ($strOutcome === "skipped")
				{
					return "authorization_required";
				}
			}
			else if (!$this->IsBatch())
			{
				$this->SetResultArray($this->PublicStatus($arrayRow));
			}
			return $strOutcome;
		}

		function TokenIsValid($arrayRow,$arrayPayload)
		{
			if (ArrayGetValue($arrayPayload,"access_token") === "")
			{
				return false;
			}
			return (int)$arrayRow["EXPIRES_AT"] > time()+5;
		}

		function PublicStatus($arrayRow)
		{
			unset($arrayRow["PAYLOAD"]);
			return $arrayRow;
		}

		function Authorize(&$arrayRow,$arrayClient)
		{
			if ($arrayClient["grant_type"] !== "authorization_code")
			{
				$this->SetError("OAUTH2_GRANT_NOT_INTERACTIVE");
				return "failed";
			}
			$strRedirect = $this->GetParam("redirect_uri");
			if (!in_array($strRedirect,$arrayClient["redirect_urls"],true))
			{
				$this->SetError("OAUTH2_REDIRECT_NOT_ALLOWED");
				return "failed";
			}
			$strState = self::OAuth2RandomSecret();
			$strVerifier = self::OAuth2RandomSecret();
			if ($strState === false)
			{
				return "failed";
			}
			if ($strVerifier === false)
			{
				return "failed";
			}
			$arrayPayload = array
			(
				"binding" => $this->ClientBinding($arrayClient),
				"state" => $strState,"code_verifier" => $strVerifier,
				"redirect_uri" => $strRedirect,"authorization_expires" => time()+600,
				"principal" => $this->m_arrayPrincipal["name"]
			);
			$strURL = OAuth2AuthorizationURL(array
			(
				"endpoint" => $arrayClient["authorization_url"],"client_id" => $arrayClient["client_id"],
				"redirect_uri" => $strRedirect,"state" => $strState,"code_verifier" => $strVerifier,
				"scope" => $arrayClient["scopes"],"parameters" => $arrayClient["authorization_parameters"]
			));
			if ($strURL === false)
			{
				return "failed";
			}
			$strPayload = $this->EncodePayload($arrayPayload,$arrayRow["CONNECTION_KEY"]);
			if ($strPayload === false)
			{
				return "failed";
			}
			if (!$this->SaveConnection($arrayRow,array
			(
				"PAYLOAD" => $strPayload,"STATUS" => "pending","PROVIDER" => $arrayClient["provider"],
				"EXPIRES_AT" => 0,"NEXT_REFRESH" => 0,"FAILURE_COUNT" => 0,"FAILURE_CODE" => ""
			)))
			{
				return "failed";
			}
			$this->SetResultArray(array("AUTHORIZATION_URL" => $strURL,"STATE" => $strState,"EXPIRES_AT" => time()+600));
			return "authorized";
		}

		function ProviderOptions($arrayClient,$bRevoke = false)
		{
			$arrayOptions = array
			(
				"endpoint" => $arrayClient["token_url"],"client_id" => $arrayClient["client_id"],
				"auth_method" => $arrayClient["auth_method"],"timeout" => $arrayClient["timeout"],
				"parameters" => $arrayClient["token_parameters"]
			);
			if ($arrayClient["auth_method"] !== "none")
			{
				$arrayOptions["client_secret"] = $arrayClient["client_secret"];
			}
			if ($bRevoke)
			{
				$arrayOptions["endpoint"] = $arrayClient["revocation_url"];
				$arrayOptions["parameters"] = $arrayClient["revocation_parameters"];
			}
			return $arrayOptions;
		}

		function RequestProvider($arrayOptions,$bRevoke = false)
		{
			$arrayRequest = OAuth2RequestOptions($arrayOptions,$bRevoke);
			if ($arrayRequest === false)
			{
				return OAuth2Result("invalid_request");
			}
			$strResponse = HttpRequest($arrayRequest);
			$arrayResult = OAuth2ParseResponse($strResponse,$bRevoke);
			$arrayResult["retry_after"] = 0;
			if (is_string($strResponse))
			{
				// Strip interim/CONNECT blocks before reading the final header only.
				while (RegExpMatch($strResponse,'~^HTTP/[0-9.]+ (?:1[0-9]{2}|200 Connection established)~i'))
				{
					$nEnd = strpos($strResponse,"\r\n\r\n");
					if ($nEnd === false)
					{
						break;
					}
					$strResponse = substr($strResponse,$nEnd+4);
				}
				$nEnd = strpos($strResponse,"\r\n\r\n");
				if ($nEnd !== false)
				{
					$arrayResult["retry_after"] = self::OAuth2RetryAfter(substr($strResponse,0,$nEnd),time());
				}
			}
			return $arrayResult;
		}

		function CanRequest($arrayRow)
		{
			if ((int)$arrayRow["RETRY_AFTER"] > time())
			{
				return false;
			}
			$strSQL = "SELECT MAX(`RETRY_AFTER`) AS `UNTIL` FROM ".MakeSQL_Helper_Table($this->GetDatabaseTableName("oauth2token"))." WHERE `PROVIDER` = ".MakeSQL_Helper_Value($arrayRow["PROVIDER"]);
			if (!$this->DatabaseQuery($strSQL))
			{
				return false;
			}
			$arrayRows = $this->m_database->GetData();
			return (int)ArrayGetValue($arrayRows,0,"UNTIL") <= time();
		}

		function Exchange(&$arrayRow,$arrayClient,$arrayPayload)
		{
			if ($arrayRow["STATUS"] !== "pending")
			{
				return "authorization_required";
			}
			if ((int)ArrayGetValue($arrayPayload,"authorization_expires") <= time())
			{
				return $this->PermanentFailure($arrayRow,"authorization_expired","authorization_required");
			}
			$strState = ArrayGetValue($arrayPayload,"state");
			if ($strState === "")
			{
				return "authorization_required";
			}
			if (!hash_equals($strState,$this->GetParam("state")))
			{
				$this->SetError("OAUTH2_STATE_INVALID");
				return "failed";
			}
			if (ArrayGetValue($arrayPayload,"principal") !== $this->m_arrayPrincipal["name"])
			{
				$this->SetError("OAUTH2_ACCESS_DENIED");
				return "failed";
			}
			if ($this->GetParam("code") === "")
			{
				$this->SetError("OAUTH2_CODE_REQUIRED");
				return "failed";
			}
			if (!$this->CanRequest($arrayRow))
			{
				return "deferred";
			}
			$arrayOptions = $this->ProviderOptions($arrayClient);
			$arrayOptions["grant_type"] = "authorization_code";
			$arrayOptions["code"] = $this->GetParam("code");
			$arrayOptions["redirect_uri"] = $arrayPayload["redirect_uri"];
			$arrayOptions["code_verifier"] = $arrayPayload["code_verifier"];
			// Consume state before the remote operation. A replay cannot exchange twice.
			if (!$this->SaveConnection($arrayRow,array("STATUS" => "exchanging","PAYLOAD" => "","LAST_ATTEMPT" => time(),"NEXT_REFRESH" => time())))
			{
				return "failed";
			}
			$arrayResponse = $this->RequestProvider($arrayOptions);
			if (!$arrayResponse["success"])
			{
				$this->ApplyProviderCooldown($arrayRow,$arrayClient,$arrayResponse);
				return $this->PermanentFailure($arrayRow,self::OAuth2FailureCode($arrayResponse),"authorization_required",(int)$arrayResponse["statuscode"]);
			}
			$arrayPayload = array("scope" => $arrayClient["scopes"]);
			$strOutcome = $this->StoreTokens($arrayRow,$arrayClient,$arrayPayload,$arrayResponse);
			if ($strOutcome === "refreshed")
			{
				$this->SetResultArray($this->PublicStatus($arrayRow));
			}
			return $strOutcome;
		}

		function RefreshConnection(&$arrayRow,$arrayClient,&$arrayPayload)
		{
			if (!$this->CanRequest($arrayRow))
			{
				return "deferred";
			}
			$arrayOptions = $this->ProviderOptions($arrayClient);
			if ($arrayClient["grant_type"] === "client_credentials")
			{
				$arrayOptions["grant_type"] = "client_credentials";
				$arrayOptions["scope"] = $arrayClient["scopes"];
			}
			else
			{
				$strRefreshToken = ArrayGetValue($arrayPayload,"refresh_token");
				if ($strRefreshToken === "")
				{
					return $this->PermanentFailure($arrayRow,"refresh_token_missing","authorization_required");
				}
				$arrayOptions["grant_type"] = "refresh_token";
				$arrayOptions["refresh_token"] = $strRefreshToken;
				$arrayOptions["parameters"] = array_merge($arrayClient["token_parameters"],$arrayClient["refresh_parameters"]);
			}
			if (!$this->SaveConnection($arrayRow,array("STATUS" => "refreshing","LAST_ATTEMPT" => time(),"NEXT_REFRESH" => time())))
			{
				return "failed";
			}
			$arrayResponse = $this->RequestProvider($arrayOptions);
			if (!$arrayResponse["success"])
			{
				return $this->RecordFailure($arrayRow,$arrayClient,$arrayResponse);
			}
			return $this->StoreTokens($arrayRow,$arrayClient,$arrayPayload,$arrayResponse);
		}

		function StoreTokens(&$arrayRow,$arrayClient,&$arrayPayload,$arrayResponse)
		{
			$arrayData = $arrayResponse["data"];
			$nLifetime = $arrayClient["default_expires_in"];
			if (ArrayKeyExists($arrayData,"expires_in"))
			{
				$nLifetime = (int)$arrayData["expires_in"];
			}
			if ($nLifetime <= 5)
			{
				return $this->PermanentFailure($arrayRow,"expiry_missing_or_invalid","authorization_required");
			}
			$nLifetime = min(31536000,$nLifetime);
			$arrayNew = self::OAuth2TokenPayload($arrayData,$arrayPayload);
			$arrayNew["binding"] = $this->ClientBinding($arrayClient);
			$strPayload = $this->EncodePayload($arrayNew,$arrayRow["CONNECTION_KEY"]);
			if ($strPayload === false)
			{
				return "failed";
			}
			$nNow = time();
			$nExpires = (int)$arrayRow["LAST_ATTEMPT"]+$nLifetime;
			if ($nExpires <= $nNow+5)
			{
				return $this->PermanentFailure($arrayRow,"expiry_too_short","authorization_required");
			}
			$nNext = 0;
			if ($arrayClient["automatic_refresh"])
			{
				$nAdvance = min($arrayClient["refresh_advance"],(int)floor($nLifetime/2));
				$nNext = max($nNow+1,$nExpires-$nAdvance);
				if ($arrayClient["grant_type"] === "authorization_code")
				{
					if ($arrayNew["refresh_token"] === "")
					{
						$nNext = $nExpires;
					}
				}
			}
			// One committed UPDATE replaces the encrypted access+refresh pair and
			// its metadata. An omitted/empty refresh token preserves the old value.
			if (!$this->SaveConnection($arrayRow,array
			(
				"PAYLOAD" => $strPayload,"STATUS" => "active","EXPIRES_AT" => $nExpires,
				"NEXT_REFRESH" => $nNext,"LAST_REFRESH" => $nNow,"RETRY_AFTER" => 0,
				"FAILURE_COUNT" => 0,"FAILURE_CODE" => "","HTTP_STATUS" => (int)$arrayResponse["statuscode"]
			)))
			{
				return "failed";
			}
			$arrayPayload = $arrayNew;
			return "refreshed";
		}

		function ApplyProviderCooldown(&$arrayRow,$arrayClient,$arrayResponse)
		{
			$nStatus = (int)$arrayResponse["statuscode"];
			$nDelay = (int)ArrayGetValue($arrayResponse,"retry_after");
			if ($nStatus === 429)
			{
				$nDelay = max($arrayClient["retry_base"],$nDelay);
			}
			if ($nDelay <= 0)
			{
				return true;
			}
			$nUntil = time()+$nDelay;
			$strSQL = "UPDATE ".MakeSQL_Helper_Table($this->GetDatabaseTableName("oauth2token"))." SET `RETRY_AFTER` = GREATEST(`RETRY_AFTER`,".$nUntil.") WHERE `PROVIDER` = ".MakeSQL_Helper_Value($arrayRow["PROVIDER"]);
			if (!$this->DatabaseQuery($strSQL))
			{
				return false;
			}
			$arrayRow["RETRY_AFTER"] = max((int)$arrayRow["RETRY_AFTER"],$nUntil);
			return true;
		}

		function RecordFailure(&$arrayRow,$arrayClient,$arrayResponse)
		{
			$strCode = self::OAuth2FailureCode($arrayResponse);
			$nStatus = (int)$arrayResponse["statuscode"];
			if (!$this->ApplyProviderCooldown($arrayRow,$arrayClient,$arrayResponse))
			{
				return "failed";
			}
			if ($strCode === "invalid_grant")
			{
				return $this->PermanentFailure($arrayRow,$strCode,"authorization_required",$nStatus);
			}
			if ($arrayClient["grant_type"] === "authorization_code")
			{
				if ($nStatus < 400)
				{
					if (in_array($strCode,array("transport_error","invalid_response"),true))
					{
						return $this->PermanentFailure($arrayRow,"refresh_outcome_unknown","authorization_required",$nStatus);
					}
				}
			}
			$bTransient = in_array($nStatus,array(0,408,425,429),true);
			if ($nStatus >= 500)
			{
				$bTransient = true;
			}
			if (in_array($strCode,array("temporarily_unavailable","server_error"),true))
			{
				$bTransient = true;
			}
			if (in_array($strCode,array("invalid_client","unauthorized_client","invalid_scope","unsupported_grant_type","invalid_request"),true))
			{
				$bTransient = false;
			}
			$nFailures = (int)$arrayRow["FAILURE_COUNT"]+1;
			if ($nFailures >= $arrayClient["max_attempts"])
			{
				$bTransient = false;
			}
			if (!$bTransient)
			{
				return $this->PermanentFailure($arrayRow,$strCode,"failed",$nStatus);
			}
			$nNext = time()+self::OAuth2RetryDelay($arrayClient,$nFailures,(int)ArrayGetValue($arrayResponse,"retry_after"));
			if (!$this->SaveConnection($arrayRow,array
			(
				"STATUS" => "retry","NEXT_REFRESH" => $nNext,"RETRY_AFTER" => max($nNext,(int)$arrayRow["RETRY_AFTER"]),
				"FAILURE_COUNT" => $nFailures,"FAILURE_CODE" => $strCode,"HTTP_STATUS" => $nStatus
			)))
			{
				return "failed";
			}
			return "deferred";
		}

		function PermanentFailure(&$arrayRow,$strCode,$strStatus,$nHTTP = 0)
		{
			if ($arrayRow["STATUS"] === $strStatus)
			{
				if ($arrayRow["FAILURE_CODE"] === $strCode)
				{
					return $strStatus;
				}
			}
			if (!$this->SaveConnection($arrayRow,array
			(
				"STATUS" => $strStatus,"NEXT_REFRESH" => 0,"FAILURE_CODE" => $strCode,
				"FAILURE_COUNT" => (int)$arrayRow["FAILURE_COUNT"]+1,"HTTP_STATUS" => $nHTTP
			)))
			{
				return "failed";
			}
			$this->SystemLog("ERROR","OAUTH2_CONNECTION_FAILURE","OAuth2 connection requires intervention.",array
			(
				"connection" => $arrayRow["CONNECTION_KEY"],"failure" => $strCode,"status" => $strStatus
			));
			return $strStatus;
		}

		function Revoke(&$arrayRow,$arrayClient,$arrayPayload)
		{
			if ($arrayRow["STATUS"] === "revoked")
			{
				$this->SetResultArray($this->PublicStatus($arrayRow));
				return "revoked";
			}
			if ($arrayClient["revocation_url"] === "")
			{
				$this->SetError("OAUTH2_REVOCATION_UNSUPPORTED");
				return "failed";
			}
			if (!$this->CanRequest($arrayRow))
			{
				return "deferred";
			}
			if (!$this->SaveConnection($arrayRow,array("STATUS" => "revoking","NEXT_REFRESH" => 0)))
			{
				return "failed";
			}
			$arrayTypes = array("refresh_token","access_token");
			foreach ($arrayTypes as $strType)
			{
				$strToken = ArrayGetValue($arrayPayload,$strType);
				if ($strToken === "")
				{
					continue;
				}
				$arrayOptions = $this->ProviderOptions($arrayClient,true);
				$arrayOptions["token"] = $strToken;
				$arrayOptions["token_type_hint"] = $strType;
				$arrayResponse = $this->RequestProvider($arrayOptions,true);
				if (!$arrayResponse["success"])
				{
					$this->ApplyProviderCooldown($arrayRow,$arrayClient,$arrayResponse);
					return $this->PermanentFailure($arrayRow,"revocation_failed","failed",(int)$arrayResponse["statuscode"]);
				}
			}
			if (!$this->SaveConnection($arrayRow,array
			(
				"STATUS" => "revoked","PAYLOAD" => "","EXPIRES_AT" => 0,
				"NEXT_REFRESH" => 0,"FAILURE_CODE" => "","FAILURE_COUNT" => 0
			)))
			{
				return "failed";
			}
			$this->SetResultArray($this->PublicStatus($arrayRow));
			return "revoked";
		}

		function CommandRefresh()
		{
			$nLimit = $this->m_nBatchSize;
			if ($this->GetParam("batch_size") !== "")
			{
				$nLimit = min($nLimit,(int)$this->GetParam("batch_size"));
			}
			$arrayStats = array
			(
				"selected" => 0,"processed" => 0,"refreshed" => 0,"deferred" => 0,
				"busy" => 0,"skipped" => 0,"denied" => 0,"failed" => 0,"authorization_required" => 0
			);
			$arrayClientNames = array();
			foreach ($this->m_arrayClients as $strName => $arrayClient)
			{
				if ($arrayClient["automatic_refresh"])
				{
					$arrayClientNames[] = MakeSQL_Helper_Value($strName);
				}
			}
			if (count($arrayClientNames) === 0)
			{
				$this->SetResultArray($arrayStats);
				return;
			}
			$strFilter = " AND `CLIENT` IN (".implode(",",$arrayClientNames).")";
			if (!$this->m_arrayPrincipal["admin"])
			{
				$arrayPermissions = array("CLIENT" => "clients","CONTEXT_TYPE" => "context_types","CONTEXT_ID" => "context_ids","CONNECTION_NAME" => "connections");
				foreach ($arrayPermissions as $strField => $strPermission)
				{
					$arrayAllowed = $this->m_arrayPrincipal[$strPermission];
					if (!in_array("*",$arrayAllowed,true))
					{
						if (count($arrayAllowed) === 0)
						{
							$this->SetResultArray($arrayStats);
							return;
						}
						$strFilter .= " AND `".$strField."` IN (".implode(",",array_map("MakeSQL_Helper_Value",$arrayAllowed)).")";
					}
				}
			}
			$strSQL = "SELECT `CLIENT`,`CONTEXT_TYPE`,`CONTEXT_ID`,`CONNECTION_NAME` FROM ".MakeSQL_Helper_Table($this->GetDatabaseTableName("oauth2token"))." WHERE `STATUS` IN ('active','retry','refreshing','exchanging') AND `NEXT_REFRESH` > 0 AND `NEXT_REFRESH` <= ".time()." AND `RETRY_AFTER` <= ".time().$strFilter." ORDER BY `NEXT_REFRESH`,`CONNECTION_KEY` LIMIT ".(int)$nLimit;
			if (!$this->DatabaseQuery($strSQL))
			{
				return;
			}
			$arrayRows = $this->m_database->GetData();
			$arrayStats["selected"] = count($arrayRows);
			foreach ($arrayRows as $arrayRow)
			{
				if (time()-$this->m_nStarted >= $this->m_nBudget)
				{
					break;
				}
				$arrayClient = ArrayGetValue($this->m_arrayClients,$arrayRow["CLIENT"]);
				if (is_array($arrayClient))
				{
					if (!$arrayClient["automatic_refresh"])
					{
						$arrayStats["skipped"]++;
						continue;
					}
				}
				$strOutcome = $this->ProcessConnection($arrayRow,"refresh");
				$arrayStats["processed"]++;
				if (isset($arrayStats[$strOutcome]))
				{
					$arrayStats[$strOutcome]++;
				}
				if ($this->GetError() !== "")
				{
					break;
				}
			}
			$arrayStats["elapsed_seconds"] = time()-$this->m_nStarted;
			$arrayStats["batch_size"] = $nLimit;
			$this->SetResultArray($arrayStats);
		}

		function CommandInstall()
		{
			parent::CommandInstall();
			if ($this->GetError() !== "")
			{
				return;
			}
			// WDK's standard idempotent named-job installer. The scheduler resolves
			// system/oauth2's access code from its own environment configuration.
			$this->Install_AddScheduledJob("System-OAuth2-Refresh",array("command" => "refresh"),"*","*","*","*","*",90);
			if ($this->GetError() === "")
			{
				if ($this->CheckScheduledJob(true))
				{
					$this->SetResultValue(true,"INSTALLED");
				}
			}
		}

		function CheckSchedulerConfiguration()
		{
			$arrayPrincipal = OAuth2PreparePrincipalConfig($this->GetConfigArray(),$this->GetConfig("oauth2_scheduler_principal"));
			if (!is_array($arrayPrincipal))
			{
				$this->SetError("OAUTH2_SCHEDULER_PRINCIPAL_REQUIRED");
				return false;
			}
			if ($arrayPrincipal["admin"])
			{
				return true;
			}
			if (!$arrayPrincipal["scheduler"])
			{
				$this->SetError("OAUTH2_SCHEDULER_PERMISSION_REQUIRED");
				return false;
			}
			if (!in_array("refresh",$arrayPrincipal["commands"],true))
			{
				$this->SetError("OAUTH2_SCHEDULER_PERMISSION_REQUIRED");
				return false;
			}
			$arrayPermissions = array("clients","context_types","context_ids","connections");
			foreach ($arrayPermissions as $strPermission)
			{
				if (!in_array("*",$arrayPrincipal[$strPermission],true))
				{
					$this->SetError("OAUTH2_SCHEDULER_PERMISSION_REQUIRED");
					return false;
				}
			}
			return true;
		}

		function CheckScheduledJob($bRepair = false)
		{
			$consumer = new CWebServiceConsumerWebApplication($this);
			$consumer->SetTrace(false);
			$arrayQuery = array
			(
				"command" => "list","filter1" => "job_name","filter1_value" => "System-OAuth2-Refresh",
				"filter1_operator" => "=","format" => "json"
			);
			if (!$consumer->ConsumeWebService("system/scheduler",$arrayQuery,15))
			{
				$this->SetError("OAUTH2_SCHEDULER_CHECK_FAILED");
				return false;
			}
			$arrayJobs = $consumer->GetResultValue("LIST");
			if (!is_array($arrayJobs))
			{
				$this->SetError("OAUTH2_SCHEDULER_JOB_MISSING");
				return false;
			}
			$arrayExpected = array
			(
				"job_url" => "system/oauth2","job_postparams" => "command=refresh","job_active" => "1",
				"schedule_minute" => "*","schedule_hour" => "*","schedule_dayofmonth" => "*",
				"schedule_month" => "*","schedule_dayofweek" => "*","timeout_seconds" => "90"
			);
			foreach ($arrayJobs as $arrayJob)
			{
				if (ArrayGetValue($arrayJob,"JOB_NAME") !== "System-OAuth2-Refresh")
				{
					continue;
				}
				if ($bRepair)
				{
					$arrayParams = array_merge($arrayExpected,array("command" => "set","job_id" => $arrayJob["JOB_ID"],"format" => "json"));
					if (!$consumer->ConsumeWebService("system/scheduler",$arrayParams,15))
					{
						$this->SetError("OAUTH2_SCHEDULER_UPDATE_FAILED");
						return false;
					}
					return true;
				}
				foreach ($arrayExpected as $strName => $strValue)
				{
					if (trim((string)ArrayGetValue($arrayJob,strtoupper($strName))) !== $strValue)
					{
						$this->SetError("OAUTH2_SCHEDULER_JOB_INVALID");
						return false;
					}
				}
				return true;
			}
			$this->SetError("OAUTH2_SCHEDULER_JOB_MISSING");
			return false;
		}

		function CommandSelfCheck()
		{
			parent::CommandSelfCheck();
			if ($this->GetError() !== "")
			{
				return;
			}
			$arrayFields = array();
			$arrayEntityDefinition = $this->GetEntityDefinition("oauth2token");
			foreach ($arrayEntityDefinition["attributes"] as $strAttribute => $arrayAttribute)
			{
				if (!ArrayGetValue($arrayAttribute,"nostorage"))
				{
					$arrayFields[] = "`".$this->GetFieldName("oauth2token",$strAttribute)."`";
				}
			}
			if (!$this->DatabaseQuery("SELECT ".implode(",",$arrayFields)." FROM ".MakeSQL_Helper_Table($this->GetDatabaseTableName("oauth2token"))." LIMIT 0"))
			{
				return;
			}
			if (!$this->CheckOAuth2Configuration())
			{
				return;
			}
			$strProbe = self::OAuth2RandomSecret();
			if ($strProbe === false)
			{
				$this->SetError("OAUTH2_RANDOM_UNAVAILABLE");
				return;
			}
			$strPayload = $this->EncodePayload(array("probe" => $strProbe),"selfcheck");
			if ($strPayload === false)
			{
				return;
			}
			$arrayDecoded = $this->DecodePayload(array("PAYLOAD" => $strPayload,"CONNECTION_KEY" => "selfcheck"));
			if (ArrayGetValue($arrayDecoded,"probe") !== $strProbe)
			{
				$this->SetError("OAUTH2_ENCRYPTION_FAILED");
				return;
			}
			if (!$this->DatabaseQuery("SELECT * FROM ".MakeSQL_Helper_Table($this->GetDatabaseTableName("oauth2token"))." WHERE `PAYLOAD` <> '' LIMIT 1"))
			{
				return;
			}
			$arrayRows = $this->m_database->GetData();
			if (count($arrayRows) > 0)
			{
				if ($this->DecodePayload($arrayRows[0]) === false)
				{
					return;
				}
			}
			$strLock = $this->LockConnection("selfcheck");
			if ($strLock === false)
			{
				$this->SetError("OAUTH2_LOCK_UNAVAILABLE");
				return;
			}
			$this->ReleaseConnection($strLock);
			if (!function_exists("curl_init"))
			{
				$this->SetError("OAUTH2_HTTP_UNAVAILABLE");
				return;
			}
			if ($this->GetWebserviceURL("system/log") === "")
			{
				$this->SetError("OAUTH2_LOG_NOT_CONFIGURED");
				return;
			}
			if ($this->GetWebserviceURL("system/scheduler") === "")
			{
				$this->SetError("OAUTH2_SCHEDULER_NOT_CONFIGURED");
				return;
			}
			if (!$this->CheckSchedulerConfiguration())
			{
				return;
			}
			if (!$this->CheckScheduledJob())
			{
				return;
			}
			$this->SetResultArray(array("READY" => true,"CLIENT_COUNT" => count($this->m_arrayClients),"BATCH_SIZE" => $this->m_nBatchSize));
		}

		static
		function OAuth2Permission($arrayPrincipal,$strCommand,$arrayIdentity = null)
		{
			if (!is_array($arrayPrincipal))
			{
				return false;
			}
			if ($arrayPrincipal["admin"])
			{
				return true;
			}
			if (in_array($strCommand,array("install","selfcheck","help"),true))
			{
				return false;
			}
			if (!in_array($strCommand,$arrayPrincipal["commands"],true))
			{
				return false;
			}
			if ($arrayIdentity === null)
			{
				return false;
			}
			$arrayFields = array
			(
				"CLIENT" => "clients","CONTEXT_TYPE" => "context_types",
				"CONTEXT_ID" => "context_ids","CONNECTION_NAME" => "connections"
			);
			foreach ($arrayFields as $strField => $strPermission)
			{
				$arrayAllowed = $arrayPrincipal[$strPermission];
				if (!in_array("*",$arrayAllowed,true))
				{
					if (!in_array($arrayIdentity[$strField],$arrayAllowed,true))
					{
						return false;
					}
				}
			}
			return true;
		}
	
		static
		function OAuth2ConnectionKey($arrayIdentity)
		{
			return hash("sha256",JsonEncode(array
			(
				$arrayIdentity["CLIENT"],$arrayIdentity["CONTEXT_TYPE"],
				$arrayIdentity["CONTEXT_ID"],$arrayIdentity["CONNECTION_NAME"]
			)));
		}
	
		static
		function OAuth2RandomSecret()
		{
			$strBytes = MakeInitVector("rijndael-256");
			if ($strBytes === false)
			{
				return false;
			}
			return rtrim(strtr(base64_encode($strBytes),"+/","-_"),"=");
		}
	
		// Only allowlisted local failure codes may reach metadata, logs or callers.
		static
		function OAuth2FailureCode($arrayResponse)
		{
			$strError = ArrayGetValue($arrayResponse,"error");
			$arrayAllowed = array
			(
				"invalid_grant","invalid_client","unauthorized_client","invalid_scope",
				"unsupported_grant_type","invalid_request","transport_error",
				"invalid_response","temporarily_unavailable","server_error"
			);
			if (in_array($strError,$arrayAllowed,true))
			{
				return $strError;
			}
			if ((int)$arrayResponse["statuscode"] === 429)
			{
				return "rate_limited";
			}
			return "provider_error";
		}
	
		static
		function OAuth2RetryDelay($arrayClient,$nFailures,$nRetryAfter = 0)
		{
			$nDelay = min($arrayClient["retry_max"],$arrayClient["retry_base"] * pow(2,min(20,max(0,$nFailures-1))));
			return (int)max($nDelay,$nRetryAfter);
		}
	
		static
		function OAuth2RetryAfter($strHeaders,$nNow)
		{
			if (!preg_match('/^Retry-After:\s*([^\r\n]+)\r?$/mi',$strHeaders,$arrayMatches))
			{
				return 0;
			}
			$strValue = trim($arrayMatches[1]);
			if (RegExpMatch($strValue,'/^[0-9]+$/D'))
			{
				return (int)min(31536000,(float)$strValue);
			}
			$nTime = strtotime($strValue);
			if ($nTime === false)
			{
				return 0;
			}
			return (int)min(31536000,max(0,$nTime-$nNow));
		}
	
		static
		function OAuth2TokenPayload($arrayResponse,$arrayPrevious)
		{
			$arrayPayload = array();
			$arrayFields = array("access_token","refresh_token","token_type","scope");
			foreach ($arrayFields as $strField)
			{
				$arrayPayload[$strField] = ArrayGetValue($arrayResponse,$strField);
			}
			if ($arrayPayload["refresh_token"] === "")
			{
				$arrayPayload["refresh_token"] = ArrayGetValue($arrayPrevious,"refresh_token");
			}
			if (!ArrayKeyExists($arrayResponse,"scope"))
			{
				$arrayPayload["scope"] = ArrayGetValue($arrayPrevious,"scope");
			}
			return $arrayPayload;
		}
	}
