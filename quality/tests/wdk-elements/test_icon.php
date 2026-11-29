<?php
	

	class CTest extends CUnitTest
	{
		function __construct()
		{
			parent::__construct('Test Element Icon');
		}
		
		function OnInit()
		{
			parent::OnInit(); 
			$this->SetResult(true);
			return true;
		}
		
		function OnTest()
		{
			parent::OnTest();

			$strURL = 'https://'.GetRootURL().'quality/testwebsite/?content=test-element-icon';

			$this->TestCase_CheckURL(
				$strURL,
				array('<i class="fa fa-link fa-fw" aria-hidden="true"></i>',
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
					'<p data-icon-case="file-pdf-o-"><i class="fa fa-file-pdf-o fa-fw" aria-hidden="true"></i></p>'));
		}
		

		
	}
	
	
		


		
