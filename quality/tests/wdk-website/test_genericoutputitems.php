<?php
	
	require_once(GetWDKDir().'wdk_unittest.inc');
	
	class CTest extends CUnitTest
	{
		function __construct()
		{
			parent::__construct('Test Generic Output Items');
		}
		
		function OnInit()
		{
			parent::OnInit(); 
			return true;
		}
		
		function TestCase_GenericOutputItem($strContent,$arrayExpectedOutput)
		{
			$this->TestCase_CheckURL(
				$strTestWebsiteURL = 'https://'.GetRootURL().'quality/testwebsite/?content='.$strContent,
				$arrayExpectedOutput);
			
			$this->Trace('');	
			$this->Trace('');	
			
		}
		
		function OnTest()
		{
			parent::OnTest();
			
			$this->SetResult(true);
			
			$this->TestCase_GenericOutputItem(
				'test-genericoutputitem',
				array(
					HtmlEncode('https://'.GetRootURL().'quality/testwebsite/en'),
					HtmlEncode('https://'.GetRootURL().'quality/testwebsite/en/'),
					HtmlEncode('https://'.GetRootURL().'quality/testwebsite/?layout=default&command=image&id=test'),
					'<i class="fa fa-test fa-fw" aria-hidden="true"></i>',
					'<p data-icon-case="discord-brands"><i class="fab fa-discord fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="remove-"><i class="fa fa-remove fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="delete-"><i class="fa fa-remove fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="picture-o-"><i class="fa fa-picture-o fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="image-solid"><i class="fas fa-image fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="star-regular"><i class="far fa-star fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="github-"><i class="fa fa-github fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="tripadvisor-"><i class="fa fa-tripadvisor fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="arrows-"><i class="fa fa-arrows fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="arrows-alt-"><i class="fa fa-arrows-alt fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="arrows-alt-fas"><i class="fas fa-arrows-alt fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="facebook-"><i class="fa fa-facebook fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="facebook-brands"><i class="fab fa-facebook fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="calendar-o-"><i class="fa fa-calendar-o fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="calendar-far"><i class="far fa-calendar fa-fw" aria-hidden="true"></i></p>',
					'<p data-icon-case="file-pdf-o-"><i class="fa fa-file-pdf-o fa-fw" aria-hidden="true"></i></p>'
				)
				);

				
				
		}
		
		function OnCleanup()
		{
			parent::OnCleanup();
			return true;
		}
		
		
	}
	
	
		


		
