<?php

	require_once(GetWDKDir().'wdk_website.inc');
	
	class CTestWebSite extends CWebSite
	{

		function __construct(
			$arrayParams
			)
		{
			$arrayMeta = array();
			$arrayMeta['version'] = '1.0';
			$arrayMeta['author'] = 'Sascha Wildgrube';
			$arrayMeta['copyright'] = 'Refer to WDK Documentation for copyright information.';
			
		
			$arrayConfig = array();
			$arrayConfig['languages'][] = 'EN';
			$arrayConfig['languages'][] = 'DE';
			$arrayConfig['fallbacklanguage'] = StringUpperCase(ArrayGetValue($_GET,'fallbacklanguage'));
			$arrayConfig['protocols'] = array('http','https');
			$arrayConfig['underconstruction'] = '1';
			$arrayConfig['admin_email'] = GetAdminEmail();
			
			$arrayConfig['seourl'] = 'seourl';
			
			parent::__construct(
				GetRootURL(),
				GetSourceDir(),
				GetDocumentRootDir(),
				$arrayMeta,
				$arrayConfig,
				$arrayParams,
				'website_test');
					
		}
		
		function OnCommand($strCommand)
		{
			if ($strCommand == "test-httprequest")
			{
				return $this->OnCommandTestHttpRequest();
			}
			return parent::OnCommand($strCommand);
		}

		function OnCommandTestHttpRequest()
		{
			// Fixed responses for HttpRequest regression tests; echo only selected test fields.
			$strCase = ArrayGetValue($_SERVER,"HTTP_X_WDK_TEST_RESPONSE");
			header("Content-Type: application/json");
			header("Cache-Control: no-store");
			if ($strCase == "empty")
			{
				http_response_code(204);
				return false;
			}
			if ($strCase == "zero")
			{
				print("0");
				return false;
			}
			if ($strCase == "timeout")
			{
				usleep(1500000);
			}
			if (in_array($strCase,array("400","404","500"),true))
			{
				http_response_code((int)$strCase);
				print("wdk-http-error");
				return false;
			}
			if ($strCase == "redirect")
			{
				header("Location: ?command=test-httprequest",true,302);
				print("wdk-http-redirect");
				return false;
			}
			$arrayResponse = array
			(
				"method" => ArrayGetValue($_SERVER,"REQUEST_METHOD"),
				"query" => ArrayGetValue($_SERVER,"QUERY_STRING"),
				"body" => FileReadBinary("php://input"),
				"header" => ArrayGetValue($_SERVER,"HTTP_X_WDK_TEST"),
				"cookie" => $this->GetCookie("wdk-http-test")
			);
			print(JsonEncode($arrayResponse));
			return false;
		}
		function OnInitRoutingMap()
		{
			parent::OnInitRoutingMap();
			$this->LoadRoutingMap('default');
		}
		
		
		function OnInit()
		{
			return parent::OnInit();
		}
		
		function OnRenderSpecialContent($strContentID)
		{
			return '';
		}

		function OnRenderNavigation($strOutput)
		{
		}
		

		function OnCheckCondition($strCondition)
		{
			return true;	
		}
		
		function OnPreContent()
		{
		}
		
		function OnPostContent()
		{
		}	
		
		
		function OnInitAssemblyLine(&$assemblyLine)
		{
			$assembly = new CAssembly($this,'testimages');
			$assemblyLine->AddAssembly($assembly);

			$assembly = new CAssembly($this,'testdownload');
			$assemblyLine->AddAssembly($assembly);

			$assembly = new CAssembly($this,'testjavascript');
			$assemblyLine->AddAssembly($assembly);


			parent::OnInitAssemblyLine($assemblyLine);
		}		
		

	}

