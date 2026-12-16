# SPDX-FileCopyrightText: 2026 Peter Lemenkov <lemenkov@gmail.com>
# SPDX-License-Identifier: MIT

"""The names TO_CHAR writes in each NLS_DATE_LANGUAGE (#3073).

Measured from Oracle Database 23ai's TO_CHAR one language at a time, as
``TO_CHAR(d, 'FM<element>', 'NLS_DATE_LANGUAGE=<language>')``. Generated;
don't edit by hand.

Each line of ``_WIDTHS`` is a language and the widths TO_CHAR pads MONTH,
MON, DAY and DY to outside FM, in characters. Each line of ``_NAMES`` is a
language, an element as Oracle spells it in upper case, a case -- U, I or L,
for the element written in upper case, with a capital first letter, or in
lower case -- and the names in order: January to December, Monday to
Sunday, AM then PM, AD then BC.
"""

from __future__ import annotations

_WIDTHS = """
ALBANIAN|7|3|9|3
AMERICAN|9|3|9|3
AMHARIC|6|3|4|3
ARABIC|6|6|8|8
ARMENIAN|9|3|10|3
ASSAMESE|10|10|11|8
AZERBAIJANI|8|4|15|2
BANGLA|10|10|11|8
BASQUE|10|4|10|3
BELARUSIAN|10|3|10|2
BRAZILIAN PORTUGUESE|9|3|13|3
BULGARIAN|9|5|10|2
BURMESE|10|5|9|9
CANADIAN FRENCH|9|5|8|4
CATALAN|8|5|9|3
CROATIAN|8|3|11|3
CYRILLIC KAZAKH|9|3|8|2
CYRILLIC SERBIAN|9|3|9|3
CYRILLIC UZBEK|7|3|8|3
CZECH|8|3|7|2
DANISH|9|3|7|2
DARI|6|7|8|8
DIVEHI|11|11|10|10
DUTCH|9|3|9|2
EGYPTIAN|6|6|8|8
ENGLISH|9|3|9|3
ESTONIAN|9|5|9|1
FINNISH|9|6|11|2
FRENCH|9|5|8|4
GEORGIAN|10|3|9|3
GERMAN|9|3|10|2
GERMAN DIN|9|3|10|2
GREEK|11|4|9|3
GUJARATI|10|10|8|5
HEBREW|7|7|9|1
HINDI|7|7|8|5
HUNGARIAN|10|6|9|3
ICELANDIC|9|3|12|3
INDONESIAN|9|3|6|3
IRISH|16|5|12|5
ITALIAN|9|3|9|3
JAPANESE|3|3|3|1
KANNADA|9|9|8|5
KHMER|8|2|14|3
KOREAN|3|3|3|1
KYRGYZ|8|4|8|5
LAO|7|5|9|3
LATIN AMERICAN SPANISH|10|3|9|3
LATIN BOSNIAN|9|3|11|3
LATIN SERBIAN|9|3|10|3
LATIN UZBEK|8|8|10|5
LATVIAN|10|3|11|2
LITHUANIAN|9|3|14|2
MACEDONIAN|9|3|10|3
MALAY|9|3|6|6
MALAYALAM|9|9|11|7
MALTESE|9|3|9|3
MARATHI|10|10|8|5
MEXICAN SPANISH|10|3|9|3
NEPALI|10|6|8|5
NORWEGIAN|9|3|7|2
ORIYA|10|10|8|5
PERSIAN|7|7|8|8
POLISH|11|3|12|2
PORTUGUESE|9|3|13|3
PUNJABI|6|6|9|6
ROMANIAN|10|3|8|2
RUSSIAN|8|3|11|2
SIMPLIFIED CHINESE|3|3|3|3
SINHALA|11|8|14|5
SLOVAK|9|3|8|2
SLOVENIAN|9|3|10|3
SPANISH|10|3|9|3
SWAHILI|8|3|8|3
SWEDISH|9|3|7|2
TAMIL|10|5|12|7
TELUGU|10|10|9|5
THAI|10|5|8|3
TRADITIONAL CHINESE|3|3|3|3
TURKISH|7|3|9|3
TURKMEN|8|4|8|2
UKRAINIAN|8|3|9|3
URDU|6|6|6|6
VIETNAMESE|16|14|8|8
"""

_NAMES = """
ALBANIAN|MONTH|U|JANAR|SHKURT|MARS|PRILL|MAJ|QERSHOR|KORRIK|GUSHT|SHTATOR|TETOR|NËNTOR|DHJETOR
ALBANIAN|MONTH|I|Janar|Shkurt|Mars|Prill|Maj|Qershor|Korrik|Gusht|Shtator|Tetor|Nëntor|Dhjetor
ALBANIAN|MONTH|L|janar|shkurt|mars|prill|maj|qershor|korrik|gusht|shtator|tetor|nëntor|dhjetor
ALBANIAN|MON|U|JAN|SHK|MAR|PRI|MAJ|QER|KOR|GSH|SHT|TET|NËN|DHJ
ALBANIAN|MON|I|Jan|Shk|Mar|Pri|Maj|Qer|Kor|Gsh|Sht|Tet|Nën|Dhj
ALBANIAN|MON|L|Jan|Shk|Mar|Pri|Maj|Qer|Kor|Gsh|Sht|Tet|Nën|Dhj
ALBANIAN|DAY|U|E HËNË|E MARTË|E MËRKURË|E ENJTE|E PREMTE|E SHTUNË|E DIEL
ALBANIAN|DAY|I|E Hënë|E Martë|E Mërkurë|E Enjte|E Premte|E Shtunë|E Diel
ALBANIAN|DAY|L|e hënë|e martë|e mërkurë|e enjte|e premte|e shtunë|e diel
ALBANIAN|DY|U|HËN|MAR|MËR|ENJ|PRE|SHT|DIE
ALBANIAN|DY|I|Hën|Mar|Mër|Enj|Pre|Sht|Die
ALBANIAN|DY|L|Hën|Mar|Mër|Enj|Pre|Sht|Die
ALBANIAN|AM|U|PD|MD
ALBANIAN|AM|I|Pd|Md
ALBANIAN|AM|L|PD|MD
ALBANIAN|A.M.|U|PD|MD
ALBANIAN|A.M.|I|PD|MD
ALBANIAN|A.M.|L|PD|MD
ALBANIAN|AD|U|N.E.R.|P.E.R.
ALBANIAN|AD|I|N.e.r.|P.e.r.
ALBANIAN|AD|L|n.e.r.|p.e.r.
ALBANIAN|A.D.|U|N.E.R.|P.E.R.
ALBANIAN|A.D.|I|N.E.R.|P.E.R.
ALBANIAN|A.D.|L|n.e.r.|p.e.r.
AMERICAN|MONTH|U|JANUARY|FEBRUARY|MARCH|APRIL|MAY|JUNE|JULY|AUGUST|SEPTEMBER|OCTOBER|NOVEMBER|DECEMBER
AMERICAN|MONTH|I|January|February|March|April|May|June|July|August|September|October|November|December
AMERICAN|MONTH|L|january|february|march|april|may|june|july|august|september|october|november|december
AMERICAN|MON|U|JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC
AMERICAN|MON|I|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec
AMERICAN|MON|L|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec
AMERICAN|DAY|U|MONDAY|TUESDAY|WEDNESDAY|THURSDAY|FRIDAY|SATURDAY|SUNDAY
AMERICAN|DAY|I|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday
AMERICAN|DAY|L|monday|tuesday|wednesday|thursday|friday|saturday|sunday
AMERICAN|DY|U|MON|TUE|WED|THU|FRI|SAT|SUN
AMERICAN|DY|I|Mon|Tue|Wed|Thu|Fri|Sat|Sun
AMERICAN|DY|L|mon|tue|wed|thu|fri|sat|sun
AMERICAN|AM|U|AM|PM
AMERICAN|AM|I|Am|Pm
AMERICAN|AM|L|am|pm
AMERICAN|A.M.|U|A.M.|P.M.
AMERICAN|A.M.|I|A.M.|P.M.
AMERICAN|A.M.|L|a.m.|p.m.
AMERICAN|AD|U|AD|BC
AMERICAN|AD|I|Ad|Bc
AMERICAN|AD|L|ad|bc
AMERICAN|A.D.|U|A.D.|B.C.
AMERICAN|A.D.|I|A.D.|B.C.
AMERICAN|A.D.|L|a.d.|b.c.
AMHARIC|MONTH|U|ጃንዩወሪ|ፌብሩወሪ|ማርች|ኤፕረል|ሜይ|ጁን|ጁላይ|ኦገስት|ሴፕቴምበር|ኦክተውበር|ኖቬምበር|ዲሴምበር
AMHARIC|MONTH|I|ጃንዩወሪ|ፌብሩወሪ|ማርች|ኤፕረል|ሜይ|ጁን|ጁላይ|ኦገስት|ሴፕቴምበር|ኦክተውበር|ኖቬምበር|ዲሴምበር
AMHARIC|MONTH|L|ጃንዩወሪ|ፌብሩወሪ|ማርች|ኤፕረል|ሜይ|ጁን|ጁላይ|ኦገስት|ሴፕቴምበር|ኦክተውበር|ኖቬምበር|ዲሴምበር
AMHARIC|MON|U|ጃንዩ|ፌብሩ|ማርች|ኤፕረ|ሜይ|ጁን|ጁላይ|ኦገስ|ሴፕቴ|ኦክተ|ኖቬም|ዲሴም
AMHARIC|MON|I|ጃንዩ|ፌብሩ|ማርች|ኤፕረ|ሜይ|ጁን|ጁላይ|ኦገስ|ሴፕቴ|ኦክተ|ኖቬም|ዲሴም
AMHARIC|MON|L|ጃንዩ|ፌብሩ|ማርች|ኤፕረ|ሜይ|ጁን|ጁላይ|ኦገስ|ሴፕቴ|ኦክተ|ኖቬም|ዲሴም
AMHARIC|DAY|U|ሰኞ|ማክሰኞ|ረቡዕ|ሐሙስ|ዓርብ|ቅዳሜ|እሑድ
AMHARIC|DAY|I|ሰኞ|ማክሰኞ|ረቡዕ|ሐሙስ|ዓርብ|ቅዳሜ|እሑድ
AMHARIC|DAY|L|ሰኞ|ማክሰኞ|ረቡዕ|ሐሙስ|ዓርብ|ቅዳሜ|እሑድ
AMHARIC|DY|U|ሰኞ|ማክሰ|ረቡዕ|ሐሙስ|ዓርብ|ቅዳሜ|እሑድ
AMHARIC|DY|I|ሰኞ|ማክሰ|ረቡዕ|ሐሙስ|ዓርብ|ቅዳሜ|እሑድ
AMHARIC|DY|L|ሰኞ|ማክሰ|ረቡዕ|ሐሙስ|ዓርብ|ቅዳሜ|እሑድ
AMHARIC|AM|U|ጡዋት|ከሳዓት
AMHARIC|AM|I|ጡዋት|ከሳዓት
AMHARIC|AM|L|ጡዋት|ከሳዓት
AMHARIC|A.M.|U|ጡዋት|ከሳዓት
AMHARIC|A.M.|I|ጡዋት|ከሳዓት
AMHARIC|A.M.|L|ጡዋት|ከሳዓት
AMHARIC|AD|U|ዓ/ም|ዓ/ዓ
AMHARIC|AD|I|ዓ/ም|ዓ/ዓ
AMHARIC|AD|L|ዓ/ም|ዓ/ዓ
AMHARIC|A.D.|U|ዓ/ም|ዓ/ዓ
AMHARIC|A.D.|I|ዓ/ም|ዓ/ዓ
AMHARIC|A.D.|L|ዓ/ም|ዓ/ዓ
ARABIC|MONTH|U|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
ARABIC|MONTH|I|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
ARABIC|MONTH|L|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
ARABIC|MON|U|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
ARABIC|MON|I|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
ARABIC|MON|L|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
ARABIC|DAY|U|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
ARABIC|DAY|I|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
ARABIC|DAY|L|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
ARABIC|DY|U|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
ARABIC|DY|I|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
ARABIC|DY|L|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
ARABIC|AM|U|ص|م
ARABIC|AM|I|ص|م
ARABIC|AM|L|ص|م
ARABIC|A.M.|U|ص|م
ARABIC|A.M.|I|ص|م
ARABIC|A.M.|L|ص|م
ARABIC|AD|U|م|ق.م
ARABIC|AD|I|م|ق.م
ARABIC|AD|L|م|ق.م
ARABIC|A.D.|U|م|ق.م
ARABIC|A.D.|I|م|ق.م
ARABIC|A.D.|L|م|ق.م
ARMENIAN|MONTH|U|ՀՈՒՆՎԱՐ|ՓԵՏՐՎԱՐ|ՄԱՐՏ|ԱՊՐԻԼ|ՄԱՅԻՍ|ՀՈՒՆԻՍ|ՀՈՒԼԻՍ|ՕԳՈՍՏՈՍ|ՍԵՊՏԵՄԲԵՐ|ՀՈԿՏԵՄԲԵՐ|ՆՈՅԵՄԲԵՐ|ԴԵԿՏԵՄԲԵՐ
ARMENIAN|MONTH|I|Հունվար|Փետրվար|Մարտ|Ապրիլ|Մայիս|Հունիս|Հուլիս|Օգոստոս|Սեպտեմբեր|Հոկտեմբեր|Նոյեմբեր|Դեկտեմբեր
ARMENIAN|MONTH|L|Հունվար|Փետրվար|Մարտ|Ապրիլ|Մայիս|Հունիս|Հուլիս|Օգոստոս|Սեպտեմբեր|Հոկտեմբեր|Նոյեմբեր|Դեկտեմբեր
ARMENIAN|MON|U|ՀՆՎ|ՓՏՎ|ՄՐՏ|ԱՊՐ|ՄՅՍ|ՀՆՍ|ՀԼՍ|ՕԳՍ|ՍԵՊ|ՀՈ|ՆՈՅ|ԴԵԿ
ARMENIAN|MON|I|Հնվ|Փտվ|Մրտ|Ապր|Մյս|Հնս|Հլս|Օգս|Սեպ|Հո|Նոյ|Դեկ
ARMENIAN|MON|L|Հնվ|Փտվ|Մրտ|Ապր|Մյս|Հնս|Հլս|Օգս|Սեպ|Հո|Նոյ|Դեկ
ARMENIAN|DAY|U|ԵՐԿՈՒՇԱԲԹԻ|ԵՐԵՔՇԱԲԹԻ|ՉՈՐԵՔՇԱԲԹԻ|ՀԻՆԳՇԱԲԹԻ|ՈՒՐԲԱԹ|ՇԱԲԱ|ԿԻՐԱԿԻ
ARMENIAN|DAY|I|Երկուշաբթի|Երեքշաբթի|Չորեքշաբթի|Հինգշաբթի|Ուրբաթ|Շաբա|Կիրակի
ARMENIAN|DAY|L|Երկուշաբթի|Երեքշաբթի|Չորեքշաբթի|Հինգշաբթի|Ուրբաթ|Շաբա|Կիրակի
ARMENIAN|DY|U|ԵՐԿ|ԵՐՔ|ՉՈՐ|ՀՆԳ|ՈՒՐ|ՇԱԲ|ԿԻՐ
ARMENIAN|DY|I|Երկ|Երք|Չոր|Հնգ|Ուր|Շաբ|Կիր
ARMENIAN|DY|L|Երկ|Երք|Չոր|Հնգ|Ուր|Շաբ|Կիր
ARMENIAN|AM|U|ԱՌ|ԿԵ
ARMENIAN|AM|I|Առ|Կե
ARMENIAN|AM|L|Առ|Կե
ARMENIAN|A.M.|U|ԱՌ|ԿԵ
ARMENIAN|A.M.|I|ԱՌ|ԿԵ
ARMENIAN|A.M.|L|Առ|Կե
ARMENIAN|AD|U|Մ․Թ․|Մ․Թ․Ա․
ARMENIAN|AD|I|Մ․թ․|Մ․թ․ա․
ARMENIAN|AD|L|Մ․Թ․|Մ․Թ․Ա․
ARMENIAN|A.D.|U|Մ․Թ․|Մ․Թ․Ա․
ARMENIAN|A.D.|I|Մ․Թ․|Մ․Թ․Ա․
ARMENIAN|A.D.|L|Մ․Թ․|Մ․Թ․Ա․
ASSAMESE|MONTH|U|জানুৱাৰী|ফেব্ৰুৱাৰী|মাৰ্চ|এপ্ৰিল|মে|জুন|জুলাই|আগষ্ট|চেপ্টেম্বৰ|অক্টোবৰ|নবেম্বৰ|ডিচেম্বৰ
ASSAMESE|MONTH|I|জানুৱাৰী|ফেব্ৰুৱাৰী|মাৰ্চ|এপ্ৰিল|মে|জুন|জুলাই|আগষ্ট|চেপ্টেম্বৰ|অক্টোবৰ|নবেম্বৰ|ডিচেম্বৰ
ASSAMESE|MONTH|L|জানুৱাৰী|ফেব্ৰুৱাৰী|মাৰ্চ|এপ্ৰিল|মে|জুন|জুলাই|আগষ্ট|চেপ্টেম্বৰ|অক্টোবৰ|নবেম্বৰ|ডিচেম্বৰ
ASSAMESE|MON|U|জানুৱাৰী|ফেব্ৰুৱাৰী|মাৰ্চ|এপ্ৰিল|মে|জুন|জুলাই|আগষ্ট|চেপ্টেম্বৰ|অক্টোবৰ|নবেম্বৰ|ডিচেম্বৰ
ASSAMESE|MON|I|জানুৱাৰী|ফেব্ৰুৱাৰী|মাৰ্চ|এপ্ৰিল|মে|জুন|জুলাই|আগষ্ট|চেপ্টেম্বৰ|অক্টোবৰ|নবেম্বৰ|ডিচেম্বৰ
ASSAMESE|MON|L|জানুৱাৰী|ফেব্ৰুৱাৰী|মাৰ্চ|এপ্ৰিল|মে|জুন|জুলাই|আগষ্ট|চেপ্টেম্বৰ|অক্টোবৰ|নবেম্বৰ|ডিচেম্বৰ
ASSAMESE|DAY|U|সোমবাৰ|মঈঁলবাৰ|বুধবাৰ|বৃহস্পতিবাৰ|শুক্ৰবাৰ|শনিবাৰ|ৰবিবাৰ
ASSAMESE|DAY|I|সোমবাৰ|মঈঁলবাৰ|বুধবাৰ|বৃহস্পতিবাৰ|শুক্ৰবাৰ|শনিবাৰ|ৰবিবাৰ
ASSAMESE|DAY|L|সোমবাৰ|মঈঁলবাৰ|বুধবাৰ|বৃহস্পতিবাৰ|শুক্ৰবাৰ|শনিবাৰ|ৰবিবাৰ
ASSAMESE|DY|U|সোম|মঈঁল|বুধ|বৃহস্পতি|শুক্ৰ|শনি|ৰবি
ASSAMESE|DY|I|সোম|মঈঁল|বুধ|বৃহস্পতি|শুক্ৰ|শনি|ৰবি
ASSAMESE|DY|L|সোম|মঈঁল|বুধ|বৃহস্পতি|শুক্ৰ|শনি|ৰবি
ASSAMESE|AM|U|ৰাতিপুয়া|আবেলী
ASSAMESE|AM|I|ৰাতিপুয়া|আবেলী
ASSAMESE|AM|L|ৰাতিপুয়া|আবেলী
ASSAMESE|A.M.|U|ৰাতিপুয়া|আবেলী
ASSAMESE|A.M.|I|ৰাতিপুয়া|আবেলী
ASSAMESE|A.M.|L|ৰাতিপুয়া|আবেলী
ASSAMESE|AD|U|ই.|ই.পূ.
ASSAMESE|AD|I|ই.|ই.পূ.
ASSAMESE|AD|L|ই.|ই.পূ.
ASSAMESE|A.D.|U|ই.|ই.পূ.
ASSAMESE|A.D.|I|ই.|ই.পূ.
ASSAMESE|A.D.|L|ই.|ই.পূ.
AZERBAIJANI|MONTH|U|YANVAR|FEVRAL|MART|APREL|MAY|IYUN|IYUL|AVGUST|SENTYABR|OKTYABR|NOYABR|DEKABR
AZERBAIJANI|MONTH|I|Yanvar|Fevral|Mart|Aprel|May|Iyun|Iyul|Avgust|Sentyabr|Oktyabr|Noyabr|Dekabr
AZERBAIJANI|MONTH|L|yanvar|fevral|mart|aprel|may|iyun|iyul|avgust|sentyabr|oktyabr|noyabr|dekabr
AZERBAIJANI|MON|U|YAN|FEV|MAR|APR|MAY|IYUN|IYUL|AVG|SEN|OKT|NOY|DEK
AZERBAIJANI|MON|I|Yan|Fev|Mar|Apr|May|Iyun|Iyul|Avg|Sen|Okt|Noy|Dek
AZERBAIJANI|MON|L|yan|fev|mar|apr|may|iyun|iyul|avg|sen|okt|noy|dek
AZERBAIJANI|DAY|U|BAZAR ERTƏSI|ÇƏRŞƏNBƏ AXŞAMI|ÇƏRŞƏNBƏ|CÜMƏ AXŞAMI|CÜMƏ|ŞƏNBƏ|BAZAR
AZERBAIJANI|DAY|I|Bazar ertəsi|Çərşənbə axşamı|Çərşənbə|Cümə axşamı|Cümə|Şənbə|Bazar
AZERBAIJANI|DAY|L|bazar ertəsi|çərşənbə axşamı|çərşənbə|cümə axşamı|cümə|şənbə|bazar
AZERBAIJANI|DY|U|BE|ÇA|Ç|CA|C|Ş|B
AZERBAIJANI|DY|I|Be|Ça|Ç|Ca|C|Ş|B
AZERBAIJANI|DY|L|be|ça|ç|ca|c|ş|b
AZERBAIJANI|AM|U|AM|PM
AZERBAIJANI|AM|I|Am|Pm
AZERBAIJANI|AM|L|AM|PM
AZERBAIJANI|A.M.|U|AM|PM
AZERBAIJANI|A.M.|I|AM|PM
AZERBAIJANI|A.M.|L|AM|PM
AZERBAIJANI|AD|U|BEƏ|BE
AZERBAIJANI|AD|I|Beə|Be
AZERBAIJANI|AD|L|BEƏ|BE
AZERBAIJANI|A.D.|U|BEƏ|BE
AZERBAIJANI|A.D.|I|BEƏ|BE
AZERBAIJANI|A.D.|L|BEƏ|BE
BANGLA|MONTH|U|জানুয়ারী|ফেব্রুয়ারী|মার্চ|এপ্রিল|মে|জুন|জুলাই|আগস্ট|সেপ্টেম্বর|অক্টোবর|নভেম্বর|ডিসেম্বর
BANGLA|MONTH|I|জানুয়ারী|ফেব্রুয়ারী|মার্চ|এপ্রিল|মে|জুন|জুলাই|আগস্ট|সেপ্টেম্বর|অক্টোবর|নভেম্বর|ডিসেম্বর
BANGLA|MONTH|L|জানুয়ারী|ফেব্রুয়ারী|মার্চ|এপ্রিল|মে|জুন|জুলাই|আগস্ট|সেপ্টেম্বর|অক্টোবর|নভেম্বর|ডিসেম্বর
BANGLA|MON|U|জানুয়ারী|ফেব্রুয়ারী|মার্চ|এপ্রিল|মে|জুন|জুলাই|আগস্ট|সেপ্টেম্বর|অক্টোবর|নভেম্বর|ডিসেম্বর
BANGLA|MON|I|জানুয়ারী|ফেব্রুয়ারী|মার্চ|এপ্রিল|মে|জুন|জুলাই|আগস্ট|সেপ্টেম্বর|অক্টোবর|নভেম্বর|ডিসেম্বর
BANGLA|MON|L|জানুয়ারী|ফেব্রুয়ারী|মার্চ|এপ্রিল|মে|জুন|জুলাই|আগস্ট|সেপ্টেম্বর|অক্টোবর|নভেম্বর|ডিসেম্বর
BANGLA|DAY|U|সোমবার|মঈঁলবার|বুধবার|বৃহস্পতিবার|শুক্রবার|শনিবার|রবিবার
BANGLA|DAY|I|সোমবার|মঈঁলবার|বুধবার|বৃহস্পতিবার|শুক্রবার|শনিবার|রবিবার
BANGLA|DAY|L|সোমবার|মঈঁলবার|বুধবার|বৃহস্পতিবার|শুক্রবার|শনিবার|রবিবার
BANGLA|DY|U|সোম|মঈঁল|বুধ|বৃহস্পতি|শুক্র|শনি|রবি
BANGLA|DY|I|সোম|মঈঁল|বুধ|বৃহস্পতি|শুক্র|শনি|রবি
BANGLA|DY|L|সোম|মঈঁল|বুধ|বৃহস্পতি|শুক্র|শনি|রবি
BANGLA|AM|U|পূর্বাহ্ন|অপরাহ্ন
BANGLA|AM|I|পূর্বাহ্ন|অপরাহ্ন
BANGLA|AM|L|পূর্বাহ্ন|অপরাহ্ন
BANGLA|A.M.|U|পূর্বাহ্ন|অপরাহ্ন
BANGLA|A.M.|I|পূর্বাহ্ন|অপরাহ্ন
BANGLA|A.M.|L|পূর্বাহ্ন|অপরাহ্ন
BANGLA|AD|U|AD|BC
BANGLA|AD|I|Ad|Bc
BANGLA|AD|L|AD|BC
BANGLA|A.D.|U|AD|BC
BANGLA|A.D.|I|AD|BC
BANGLA|A.D.|L|AD|BC
BASQUE|MONTH|U|URTARRILAK|OTSAILAK|MARTXOAK|APIRILAK|MAIATZAK|EKAINAK|UZTAILAK|ABUZTUAK|IRAILAK|URRIAK|AZAROAK|ABENDUAK
BASQUE|MONTH|I|Urtarrilak|Otsailak|Martxoak|Apirilak|Maiatzak|Ekainak|Uztailak|Abuztuak|Irailak|Urriak|Azaroak|Abenduak
BASQUE|MONTH|L|urtarrilak|otsailak|martxoak|apirilak|maiatzak|ekainak|uztailak|abuztuak|irailak|urriak|azaroak|abenduak
BASQUE|MON|U|URT.|OTS.|MAR.|API.|MAI.|EKA.|UZT.|ABU.|IRA.|URR.|AZA.|ABE.
BASQUE|MON|I|Urt.|Ots.|Mar.|Api.|Mai.|Eka.|Uzt.|Abu.|Ira.|Urr.|Aza.|Abe.
BASQUE|MON|L|urt.|ots.|mar.|api.|mai.|eka.|uzt.|abu.|ira.|urr.|aza.|abe.
BASQUE|DAY|U|ASTELEHENA|ASTEARTEA|ASTEAZKENA|OSTEGUNA|OSTIRALA|LARUNBATA|IGANDEA
BASQUE|DAY|I|Astelehena|Asteartea|Asteazkena|Osteguna|Ostirala|Larunbata|Igandea
BASQUE|DAY|L|astelehena|asteartea|asteazkena|osteguna|ostirala|larunbata|igandea
BASQUE|DY|U|AL.|AR.|AZ.|OG.|OR.|LR.|IG.
BASQUE|DY|I|Al.|Ar.|Az.|Og.|Or.|Lr.|Ig.
BASQUE|DY|L|al.|ar.|az.|og.|or.|lr.|ig.
BASQUE|AM|U|AM|PM
BASQUE|AM|I|Am|Pm
BASQUE|AM|L|AM|PM
BASQUE|A.M.|U|AM|PM
BASQUE|A.M.|I|AM|PM
BASQUE|A.M.|L|AM|PM
BASQUE|AD|U|K.A.|K.O.
BASQUE|AD|I|K.a.|K.o.
BASQUE|AD|L|K.a.|K.o.
BASQUE|A.D.|U|K.A.|K.O.
BASQUE|A.D.|I|K.A.|K.O.
BASQUE|A.D.|L|K.a.|K.o.
BELARUSIAN|MONTH|U|СТУДЗЕНЬ|ЛЮТЫ|САКАВІК|КРАСАВІК|МАЙ|ЧЭРВЕНЬ|ЛІПЕНЬ|ЖНІВЕНЬ|ВЕРАСЕНЬ|КАСТРЫЧНІК|ЛІСТАПАД|СЬНЕЖАНЬ
BELARUSIAN|MONTH|I|Студзень|Люты|Сакавік|Красавік|Май|Чэрвень|Ліпень|Жнівень|Верасень|Кастрычнік|Лістапад|Сьнежань
BELARUSIAN|MONTH|L|студзень|люты|сакавік|красавік|май|чэрвень|ліпень|жнівень|верасень|кастрычнік|лістапад|сьнежань
BELARUSIAN|MON|U|СТУ|ЛЮТ|САК|КРА|МАЙ|ЧЭР|ЛІП|ЖНІ|ВЕР|КАС|ЛІС|СНЕ
BELARUSIAN|MON|I|Сту|Лют|Сак|Кра|Май|Чэр|Ліп|Жні|Вер|Кас|Ліс|Сне
BELARUSIAN|MON|L|сту|лют|сак|кра|май|чэр|ліп|жні|вер|кас|ліс|сне
BELARUSIAN|DAY|U|ПАНЯДЗЕЛАК|АЎТОРАК|СЕРАДА|ЧАЦВЕР|ПЯТНІЦА|СУБОТА|НЯДЗЕЛЯ
BELARUSIAN|DAY|I|Панядзелак|Аўторак|Серада|Чацвер|Пятніца|Субота|Нядзеля
BELARUSIAN|DAY|L|панядзелак|аўторак|серада|чацвер|пятніца|субота|нядзеля
BELARUSIAN|DY|U|ПН|АЎ|СР|ЧЦ|ПТ|СБ|НД
BELARUSIAN|DY|I|Пн|Аў|Ср|Чц|Пт|Сб|Нд
BELARUSIAN|DY|L|пн|аў|ср|чц|пт|сб|нд
BELARUSIAN|AM|U|AM|PM
BELARUSIAN|AM|I|Am|Pm
BELARUSIAN|AM|L|AM|PM
BELARUSIAN|A.M.|U|AM|PM
BELARUSIAN|A.M.|I|AM|PM
BELARUSIAN|A.M.|L|AM|PM
BELARUSIAN|AD|U|Н.Э|ДА Н.Э.
BELARUSIAN|AD|I|Н.э|Да Н.э.
BELARUSIAN|AD|L|н.э|да н.э.
BELARUSIAN|A.D.|U|Н.Э|ДА Н.Э.
BELARUSIAN|A.D.|I|Н.Э|ДА Н.Э.
BELARUSIAN|A.D.|L|н.э|да н.э.
BRAZILIAN PORTUGUESE|MONTH|U|JANEIRO|FEVEREIRO|MARÇO|ABRIL|MAIO|JUNHO|JULHO|AGOSTO|SETEMBRO|OUTUBRO|NOVEMBRO|DEZEMBRO
BRAZILIAN PORTUGUESE|MONTH|I|Janeiro|Fevereiro|Março|Abril|Maio|Junho|Julho|Agosto|Setembro|Outubro|Novembro|Dezembro
BRAZILIAN PORTUGUESE|MONTH|L|janeiro|fevereiro|março|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro
BRAZILIAN PORTUGUESE|MON|U|JAN|FEV|MAR|ABR|MAI|JUN|JUL|AGO|SET|OUT|NOV|DEZ
BRAZILIAN PORTUGUESE|MON|I|Jan|Fev|Mar|Abr|Mai|Jun|Jul|Ago|Set|Out|Nov|Dez
BRAZILIAN PORTUGUESE|MON|L|jan|fev|mar|abr|mai|jun|jul|ago|set|out|nov|dez
BRAZILIAN PORTUGUESE|DAY|U|SEGUNDA-FEIRA|TERÇA-FEIRA|QUARTA-FEIRA|QUINTA-FEIRA|SEXTA-FEIRA|SÁBADO|DOMINGO
BRAZILIAN PORTUGUESE|DAY|I|Segunda-Feira|Terça-Feira|Quarta-Feira|Quinta-Feira|Sexta-Feira|Sábado|Domingo
BRAZILIAN PORTUGUESE|DAY|L|segunda-feira|terça-feira|quarta-feira|quinta-feira|sexta-feira|sábado|domingo
BRAZILIAN PORTUGUESE|DY|U|SEG|TER|QUA|QUI|SEX|SÁB|DOM
BRAZILIAN PORTUGUESE|DY|I|Seg|Ter|Qua|Qui|Sex|Sáb|Dom
BRAZILIAN PORTUGUESE|DY|L|seg|ter|qua|qui|sex|sáb|dom
BRAZILIAN PORTUGUESE|AM|U|MANHÃ|TARDE
BRAZILIAN PORTUGUESE|AM|I|Manhã|Tarde
BRAZILIAN PORTUGUESE|AM|L|manhã|tarde
BRAZILIAN PORTUGUESE|A.M.|U|MANHÃ|TARDE
BRAZILIAN PORTUGUESE|A.M.|I|MANHÃ|TARDE
BRAZILIAN PORTUGUESE|A.M.|L|manhã|tarde
BRAZILIAN PORTUGUESE|AD|U|D.C.|A.C.
BRAZILIAN PORTUGUESE|AD|I|D.c.|A.c.
BRAZILIAN PORTUGUESE|AD|L|d.C.|a.C.
BRAZILIAN PORTUGUESE|A.D.|U|D.C.|A.C.
BRAZILIAN PORTUGUESE|A.D.|I|D.C.|A.C.
BRAZILIAN PORTUGUESE|A.D.|L|d.C.|a.C.
BULGARIAN|MONTH|U|ЯНУАРИ|ФЕВРУАРИ|МАРТ|АПРИЛ|МАЙ|ЮНИ|ЮЛИ|АВГУСТ|СЕПТЕМВРИ|ОКТОМВРИ|НОЕМВРИ|ДЕКЕМВРИ
BULGARIAN|MONTH|I|Януари|Февруари|Март|Април|Май|Юни|Юли|Август|Септември|Октомври|Ноември|Декември
BULGARIAN|MONTH|L|Януари|Февруари|Март|Април|Май|Юни|Юли|Август|Септември|Октомври|Ноември|Декември
BULGARIAN|MON|U|ЯН.|ФЕВ.|МАРТ.|АПР.|МАЙ.|ЮНИ.|ЮЛИ.|АВГ.|СЕП.|ОКТ.|НОЕМ.|ДЕК.
BULGARIAN|MON|I|Ян.|Фев.|Март.|Апр.|Май.|Юни.|Юли.|Авг.|Сеп.|Окт.|Ноем.|Дек.
BULGARIAN|MON|L|Ян.|Фев.|Март.|Апр.|Май.|Юни.|Юли.|Авг.|Сеп.|Окт.|Ноем.|Дек.
BULGARIAN|DAY|U|ПОНЕДЕЛНИК|ВТОРНИК|СРЯДА|ЧЕТВЪРТЪК|ПЕТЪК|СЪБОТА|НЕДЕЛЯ
BULGARIAN|DAY|I|Понеделник|Вторник|Сряда|Четвъртък|Петък|Събота|Неделя
BULGARIAN|DAY|L|Понеделник|Вторник|Сряда|Четвъртък|Петък|Събота|Неделя
BULGARIAN|DY|U|ПН|ВТ|СР|ЧТ|ПТ|СБ|НД
BULGARIAN|DY|I|Пн|Вт|Ср|Чт|Пт|Сб|Нд
BULGARIAN|DY|L|Пн|Вт|Ср|Чт|Пт|Сб|Нд
BULGARIAN|AM|U|AM|PM
BULGARIAN|AM|I|Am|Pm
BULGARIAN|AM|L|AM|PM
BULGARIAN|A.M.|U|AM|PM
BULGARIAN|A.M.|I|AM|PM
BULGARIAN|A.M.|L|AM|PM
BULGARIAN|AD|U|Н.Е.|ПР.Н.Е.
BULGARIAN|AD|I|Н.е.|Пр.н.е.
BULGARIAN|AD|L|н.е.|пр.н.е.
BULGARIAN|A.D.|U|Н.Е.|ПР.Н.Е.
BULGARIAN|A.D.|I|Н.Е.|ПР.Н.Е.
BULGARIAN|A.D.|L|н.е.|пр.н.е.
BURMESE|MONTH|U|ဇန်နဝါရီ|ဖေဖော်ဝါရီ|မတ်|ဧပြီ|မေ|ဇွန|ဇူလိုင်|ဩဂုတ်|စက်တင်ဘာ|အောက်တိုဘာ|နိုဝင်ဘာ|ဒီဇင်ဘာ
BURMESE|MONTH|I|ဇန်နဝါရီ|ဖေဖော်ဝါရီ|မတ်|ဧပြီ|မေ|ဇွန|ဇူလိုင်|ဩဂုတ်|စက်တင်ဘာ|အောက်တိုဘာ|နိုဝင်ဘာ|ဒီဇင်ဘာ
BURMESE|MONTH|L|ဇန်နဝါရီ|ဖေဖော်ဝါရီ|မတ်|ဧပြီ|မေ|ဇွန|ဇူလိုင်|ဩဂုတ်|စက်တင်ဘာ|အောက်တိုဘာ|နိုဝင်ဘာ|ဒီဇင်ဘာ
BURMESE|MON|U|ဇန|ဖေ|မတ်|ဧ|မေ|ဇွန်|ဇူ|ဩ|စက်|အောက်|နို|ဒီ
BURMESE|MON|I|ဇန|ဖေ|မတ်|ဧ|မေ|ဇွန်|ဇူ|ဩ|စက်|အောက်|နို|ဒီ
BURMESE|MON|L|ဇန|ဖေ|မတ်|ဧ|မေ|ဇွန်|ဇူ|ဩ|စက်|အောက်|နို|ဒီ
BURMESE|DAY|U|တနင်္လာ|အင်္ဂါ|ဗုဒ္ဓဟူး|ကြာသပတေး|သောကြာ|စနေ|တနင်္ဂနွေ
BURMESE|DAY|I|တနင်္လာ|အင်္ဂါ|ဗုဒ္ဓဟူး|ကြာသပတေး|သောကြာ|စနေ|တနင်္ဂနွေ
BURMESE|DAY|L|တနင်္လာ|အင်္ဂါ|ဗုဒ္ဓဟူး|ကြာသပတေး|သောကြာ|စနေ|တနင်္ဂနွေ
BURMESE|DY|U|တနင်္လာ|အင်္ဂါ|ဗုဒ္ဓဟူး|ကြာသပတေး|သောကြာ|စနေ|တနင်္ဂနွေ
BURMESE|DY|I|တနင်္လာ|အင်္ဂါ|ဗုဒ္ဓဟူး|ကြာသပတေး|သောကြာ|စနေ|တနင်္ဂနွေ
BURMESE|DY|L|တနင်္လာ|အင်္ဂါ|ဗုဒ္ဓဟူး|ကြာသပတေး|သောကြာ|စနေ|တနင်္ဂနွေ
BURMESE|AM|U|နံနက်|ညနေ
BURMESE|AM|I|နံနက်|ညနေ
BURMESE|AM|L|နံနက်|ညနေ
BURMESE|A.M.|U|နံနက်|ညနေ
BURMESE|A.M.|I|နံနက်|ညနေ
BURMESE|A.M.|L|နံနက်|ညနေ
BURMESE|AD|U|အဒေီ|ဘီစီ
BURMESE|AD|I|အဒေီ|ဘီစီ
BURMESE|AD|L|အဒေီ|ဘီစီ
BURMESE|A.D.|U|အဒေီ|ဘီစီ
BURMESE|A.D.|I|အဒေီ|ဘီစီ
BURMESE|A.D.|L|အဒေီ|ဘီစီ
CANADIAN FRENCH|MONTH|U|JANVIER|FÉVRIER|MARS|AVRIL|MAI|JUIN|JUILLET|AOÛT|SEPTEMBRE|OCTOBRE|NOVEMBRE|DÉCEMBRE
CANADIAN FRENCH|MONTH|I|Janvier|Février|Mars|Avril|Mai|Juin|Juillet|Août|Septembre|Octobre|Novembre|Décembre
CANADIAN FRENCH|MONTH|L|janvier|février|mars|avril|mai|juin|juillet|août|septembre|octobre|novembre|décembre
CANADIAN FRENCH|MON|U|JANV.|FÉVR.|MARS|AVR.|MAI|JUIN|JUIL.|AOÛT|SEPT.|OCT.|NOV.|DÉC.
CANADIAN FRENCH|MON|I|Janv.|Févr.|Mars|Avr.|Mai|Juin|Juil.|Août|Sept.|Oct.|Nov.|Déc.
CANADIAN FRENCH|MON|L|janv.|févr.|mars|avr.|mai|juin|juil.|août|sept.|oct.|nov.|déc.
CANADIAN FRENCH|DAY|U|LUNDI|MARDI|MERCREDI|JEUDI|VENDREDI|SAMEDI|DIMANCHE
CANADIAN FRENCH|DAY|I|Lundi|Mardi|Mercredi|Jeudi|Vendredi|Samedi|Dimanche
CANADIAN FRENCH|DAY|L|lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche
CANADIAN FRENCH|DY|U|LUN.|MAR.|MER.|JEU.|VEN.|SAM.|DIM.
CANADIAN FRENCH|DY|I|Lun.|Mar.|Mer.|Jeu.|Ven.|Sam.|Dim.
CANADIAN FRENCH|DY|L|lun.|mar.|mer.|jeu.|ven.|sam.|dim.
CANADIAN FRENCH|AM|U|A.M.|P.M.
CANADIAN FRENCH|AM|I|A.m.|P.m.
CANADIAN FRENCH|AM|L|a.m.|p.m.
CANADIAN FRENCH|A.M.|U|A.M.|P.M.
CANADIAN FRENCH|A.M.|I|A.M.|P.M.
CANADIAN FRENCH|A.M.|L|a.m.|p.m.
CANADIAN FRENCH|AD|U|APR.J.-C.|AV. J.-C.
CANADIAN FRENCH|AD|I|Apr.j.-C.|Av. J.-C.
CANADIAN FRENCH|AD|L|apr.J.-C.|av. J.-C.
CANADIAN FRENCH|A.D.|U|APR.J.-C.|AV. J.-C.
CANADIAN FRENCH|A.D.|I|APR.J.-C.|AV. J.-C.
CANADIAN FRENCH|A.D.|L|apr.J.-C.|av. J.-C.
CATALAN|MONTH|U|GENER|FEBRER|MARÇ|ABRIL|MAIG|JUNY|JULIOL|AGOST|SETEMBRE|OCTUBRE|NOVEMBRE|DESEMBRE
CATALAN|MONTH|I|Gener|Febrer|Març|Abril|Maig|Juny|Juliol|Agost|Setembre|Octubre|Novembre|Desembre
CATALAN|MONTH|L|gener|febrer|març|abril|maig|juny|juliol|agost|setembre|octubre|novembre|desembre
CATALAN|MON|U|GEN.|FEBR.|MARÇ|ABR.|MAIG|JUNY|JUL.|AG.|SET.|OCT.|NOV.|DES.
CATALAN|MON|I|Gen.|Febr.|Març|Abr.|Maig|Juny|Jul.|Ag.|Set.|Oct.|Nov.|Des.
CATALAN|MON|L|gen.|febr.|març|abr.|maig|juny|jul.|ag.|set.|oct.|nov.|des.
CATALAN|DAY|U|DILLUNS|DIMARTS|DIMECRES|DIJOUS|DIVENDRES|DISSABTE|DIUMENGE
CATALAN|DAY|I|Dilluns|Dimarts|Dimecres|Dijous|Divendres|Dissabte|Diumenge
CATALAN|DAY|L|dilluns|dimarts|dimecres|dijous|divendres|dissabte|diumenge
CATALAN|DY|U|DL.|DT.|DC.|DJ.|DV.|DS.|DG.
CATALAN|DY|I|Dl.|Dt.|Dc.|Dj.|Dv.|Ds.|Dg.
CATALAN|DY|L|dl.|dt.|dc.|dj.|dv.|ds.|dg.
CATALAN|AM|U|AM|PM
CATALAN|AM|I|Am|Pm
CATALAN|AM|L|AM|PM
CATALAN|A.M.|U|AM|PM
CATALAN|A.M.|I|AM|PM
CATALAN|A.M.|L|AM|PM
CATALAN|AD|U|DC|AC
CATALAN|AD|I|Dc|Ac
CATALAN|AD|L|dC|aC
CATALAN|A.D.|U|DC|AC
CATALAN|A.D.|I|DC|AC
CATALAN|A.D.|L|dC|aC
CROATIAN|MONTH|U|SIJEČANJ|VELJAČA|OŽUJAK|TRAVANJ|SVIBANJ|LIPANJ|SRPANJ|KOLOVOZ|RUJAN|LISTOPAD|STUDENI|PROSINAC
CROATIAN|MONTH|I|Siječanj|Veljača|Ožujak|Travanj|Svibanj|Lipanj|Srpanj|Kolovoz|Rujan|Listopad|Studeni|Prosinac
CROATIAN|MONTH|L|siječanj|veljača|ožujak|travanj|svibanj|lipanj|srpanj|kolovoz|rujan|listopad|studeni|prosinac
CROATIAN|MON|U|SIJ|VEL|OŽU|TRA|SVI|LIP|SRP|KOL|RUJ|LIS|STU|PRO
CROATIAN|MON|I|Sij|Vel|Ožu|Tra|Svi|Lip|Srp|Kol|Ruj|Lis|Stu|Pro
CROATIAN|MON|L|sij|vel|ožu|tra|svi|lip|srp|kol|ruj|lis|stu|pro
CROATIAN|DAY|U|PONEDJELJAK|UTORAK|SRIJEDA|ČETVRTAK|PETAK|SUBOTA|NEDJELJA
CROATIAN|DAY|I|Ponedjeljak|Utorak|Srijeda|Četvrtak|Petak|Subota|Nedjelja
CROATIAN|DAY|L|ponedjeljak|utorak|srijeda|četvrtak|petak|subota|nedjelja
CROATIAN|DY|U|PON|UTO|SRI|ČET|PET|SUB|NED
CROATIAN|DY|I|Pon|Uto|Sri|Čet|Pet|Sub|Ned
CROATIAN|DY|L|pon|uto|sri|čet|pet|sub|ned
CROATIAN|AM|U|AM|PM
CROATIAN|AM|I|Am|Pm
CROATIAN|AM|L|AM|PM
CROATIAN|A.M.|U|AM|PM
CROATIAN|A.M.|I|AM|PM
CROATIAN|A.M.|L|AM|PM
CROATIAN|AD|U|AD|PNE
CROATIAN|AD|I|Ad|Pne
CROATIAN|AD|L|AD|pne
CROATIAN|A.D.|U|AD|PNE
CROATIAN|A.D.|I|AD|PNE
CROATIAN|A.D.|L|AD|pne
CYRILLIC KAZAKH|MONTH|U|ҚАҢТАР|АҚПАН|НАУРЫЗ|СӘУІР|МАМЫР|МАУСЫМ|ШІЛДЕ|ТАМЫЗ|ҚЫРКҮЙЕК|ҚАЗАН|ҚАРАША|ЖЕЛТОҚСАН
CYRILLIC KAZAKH|MONTH|I|Қаңтар|Ақпан|Наурыз|Сәуір|Мамыр|Маусым|Шілде|Тамыз|Қыркүйек|Қазан|Қараша|Желтоқсан
CYRILLIC KAZAKH|MONTH|L|қаңтар|ақпан|наурыз|сәуір|мамыр|маусым|шілде|тамыз|қыркүйек|қазан|қараша|желтоқсан
CYRILLIC KAZAKH|MON|U|ҚАҢ|АҚП|НАУ|СӘУ|МАМ|МАУ|ШІЛ|ТАМ|ҚЫР|ҚАЗ|ҚАР|ЖЕЛ
CYRILLIC KAZAKH|MON|I|Қаң|Ақп|Нау|Сәу|Мам|Мау|Шіл|Там|Қыр|Қаз|Қар|Жел
CYRILLIC KAZAKH|MON|L|Қаң|Ақп|Нау|Сәу|Мам|Мау|Шіл|Там|Қыр|Қаз|Қар|Жел
CYRILLIC KAZAKH|DAY|U|ДҮЙСЕНБІ|СЕЙСЕНБІ|СӘРСЕНБІ|БЕЙСЕНБІ|ЖҰМА|СЕНБІ|ЖЕКСЕНБІ
CYRILLIC KAZAKH|DAY|I|Дүйсенбі|Сейсенбі|Сәрсенбі|Бейсенбі|Жұма|Сенбі|Жексенбі
CYRILLIC KAZAKH|DAY|L|Дүйсенбі|Сейсенбі|Сәрсенбі|Бейсенбі|Жұма|Сенбі|Жексенбі
CYRILLIC KAZAKH|DY|U|ДС|СС|СР|БС|ЖМ|СН|ЖК
CYRILLIC KAZAKH|DY|I|Дс|Сс|Ср|Бс|Жм|Сн|Жк
CYRILLIC KAZAKH|DY|L|Дс|Сс|Ср|Бс|Жм|Сн|Жк
CYRILLIC KAZAKH|AM|U|AM|PM
CYRILLIC KAZAKH|AM|I|Am|Pm
CYRILLIC KAZAKH|AM|L|AM|PM
CYRILLIC KAZAKH|A.M.|U|AM|PM
CYRILLIC KAZAKH|A.M.|I|AM|PM
CYRILLIC KAZAKH|A.M.|L|AM|PM
CYRILLIC KAZAKH|AD|U||
CYRILLIC KAZAKH|AD|I||
CYRILLIC KAZAKH|AD|L||
CYRILLIC KAZAKH|A.D.|U||
CYRILLIC KAZAKH|A.D.|I||
CYRILLIC KAZAKH|A.D.|L||
CYRILLIC SERBIAN|MONTH|U|ЈАНУАР|ФЕБРУАР|МАРТ|АПРИЛ|МАЈ|ЈУН|ЈУЛ|АВГУСТ|СЕПТЕМБАР|ОКТОБАР|НОВЕМБАР|ДЕЦЕМБАР
CYRILLIC SERBIAN|MONTH|I|Јануар|Фебруар|Март|Април|Мај|Јун|Јул|Август|Септембар|Октобар|Новембар|Децембар
CYRILLIC SERBIAN|MONTH|L|јануар|фебруар|март|април|мај|јун|јул|август|септембар|октобар|новембар|децембар
CYRILLIC SERBIAN|MON|U|ЈАН|ФЕБ|МАР|АПР|МАЈ|ЈУН|ЈУЛ|АВГ|СЕП|ОКТ|НОВ|ДЕЦ
CYRILLIC SERBIAN|MON|I|Јан|Феб|Мар|Апр|Мај|Јун|Јул|Авг|Сеп|Окт|Нов|Дец
CYRILLIC SERBIAN|MON|L|јан|феб|мар|апр|мај|јун|јул|авг|сеп|окт|нов|дец
CYRILLIC SERBIAN|DAY|U|ПОНЕДЕЉАК|УТОРАК|СРЕДА|ЧЕТВРТАК|ПЕТАК|СУБОТА|НЕДЕЉА
CYRILLIC SERBIAN|DAY|I|Понедељак|Уторак|Среда|Четвртак|Петак|Субота|Недеља
CYRILLIC SERBIAN|DAY|L|понедељак|уторак|среда|четвртак|петак|субота|недеља
CYRILLIC SERBIAN|DY|U|ПОН|УТО|СРЕ|ЧЕТ|ПЕТ|СУБ|НЕД
CYRILLIC SERBIAN|DY|I|Пон|Уто|Сре|Чет|Пет|Суб|Нед
CYRILLIC SERBIAN|DY|L|пон|уто|сре|чет|пет|суб|нед
CYRILLIC SERBIAN|AM|U|AM|PM
CYRILLIC SERBIAN|AM|I|Am|Pm
CYRILLIC SERBIAN|AM|L|AM|PM
CYRILLIC SERBIAN|A.M.|U|AM|PM
CYRILLIC SERBIAN|A.M.|I|AM|PM
CYRILLIC SERBIAN|A.M.|L|AM|PM
CYRILLIC SERBIAN|AD|U|Н. Е|П. Н. Е.
CYRILLIC SERBIAN|AD|I|Н. Е|П. Н. Е.
CYRILLIC SERBIAN|AD|L|н. е|п. н. е.
CYRILLIC SERBIAN|A.D.|U|Н. Е|П. Н. Е.
CYRILLIC SERBIAN|A.D.|I|Н. Е|П. Н. Е.
CYRILLIC SERBIAN|A.D.|L|н. е|п. н. е.
CYRILLIC UZBEK|MONTH|U|ЯНВАР|ФЕВРАЛ|МАРТ|АПРЕЛ|МАЙ|ИЮН|ИЮЛ|АВГУСТ|СЕНТЯБР|ОКТЯБР|НОЯБР|ДЕКАБР
CYRILLIC UZBEK|MONTH|I|Январ|Феврал|Март|Апрел|Май|Июн|Июл|Август|Сентябр|Октябр|Ноябр|Декабр
CYRILLIC UZBEK|MONTH|L|Январ|Феврал|Март|Апрел|Май|Июн|Июл|Август|Сентябр|Октябр|Ноябр|Декабр
CYRILLIC UZBEK|MON|U|ЯНВ|ФЕВ|МАР|АПР|МАЙ|ИЮН|ИЮЛ|АВГ|СЕН|ОКТ|НОЯ|ДЕК
CYRILLIC UZBEK|MON|I|Янв|Фев|Мар|Апр|Май|Июн|Июл|Авг|Сен|Окт|Ноя|Дек
CYRILLIC UZBEK|MON|L|Янв|Фев|Мар|Апр|Май|Июн|Июл|Авг|Сен|Окт|Ноя|Дек
CYRILLIC UZBEK|DAY|U|ДУШАНБА|СЕШАНБА|ЧОРШАНБА|ПАЙШАНБА|ЖУМА|ШАНБА|ЯКШАНБА
CYRILLIC UZBEK|DAY|I|Душанба|Сешанба|Чоршанба|Пайшанба|Жума|Шанба|Якшанба
CYRILLIC UZBEK|DAY|L|душанба|сешанба|чоршанба|пайшанба|жума|шанба|якшанба
CYRILLIC UZBEK|DY|U|ДШ|СШ|ЧШ|ПШ|Ж|Ш|ЯКШ
CYRILLIC UZBEK|DY|I|Дш|Сш|Чш|Пш|Ж|Ш|Якш
CYRILLIC UZBEK|DY|L|дш|сш|чш|пш|ж|ш|якш
CYRILLIC UZBEK|AM|U|AM|PM
CYRILLIC UZBEK|AM|I|Am|Pm
CYRILLIC UZBEK|AM|L|AM|PM
CYRILLIC UZBEK|A.M.|U|AM|PM
CYRILLIC UZBEK|A.M.|I|AM|PM
CYRILLIC UZBEK|A.M.|L|AM|PM
CYRILLIC UZBEK|AD|U||
CYRILLIC UZBEK|AD|I||
CYRILLIC UZBEK|AD|L||
CYRILLIC UZBEK|A.D.|U||
CYRILLIC UZBEK|A.D.|I||
CYRILLIC UZBEK|A.D.|L||
CZECH|MONTH|U|LEDEN|ÚNOR|BŘEZEN|DUBEN|KVĚTEN|ČERVEN|ČERVENEC|SRPEN|ZÁŘÍ|ŘÍJEN|LISTOPAD|PROSINEC
CZECH|MONTH|I|Leden|Únor|Březen|Duben|Květen|Červen|Červenec|Srpen|Září|Říjen|Listopad|Prosinec
CZECH|MONTH|L|leden|únor|březen|duben|květen|červen|červenec|srpen|září|říjen|listopad|prosinec
CZECH|MON|U|LED|ÚNO|BŘE|DUB|KVĚ|ČER|ČVC|SRP|ZÁŘ|ŘÍJ|LIS|PRO
CZECH|MON|I|Led|Úno|Bře|Dub|Kvě|Čer|Čvc|Srp|Zář|Říj|Lis|Pro
CZECH|MON|L|led|úno|bře|dub|kvě|čer|čvc|srp|zář|říj|lis|pro
CZECH|DAY|U|PONDĚLÍ|ÚTERÝ|STŘEDA|ČTVRTEK|PÁTEK|SOBOTA|NEDĚLE
CZECH|DAY|I|Pondělí|Úterý|Středa|Čtvrtek|Pátek|Sobota|Neděle
CZECH|DAY|L|pondělí|úterý|středa|čtvrtek|pátek|sobota|neděle
CZECH|DY|U|PO|ÚT|ST|ČT|PÁ|SO|NE
CZECH|DY|I|Po|Út|St|Čt|Pá|So|Ne
CZECH|DY|L|po|út|st|čt|pá|so|ne
CZECH|AM|U|DOPOLEDNE|ODPOLEDNE
CZECH|AM|I|Dopoledne|Odpoledne
CZECH|AM|L|dopoledne|odpoledne
CZECH|A.M.|U|DOPOLEDNE|ODPOLEDNE
CZECH|A.M.|I|DOPOLEDNE|ODPOLEDNE
CZECH|A.M.|L|dopoledne|odpoledne
CZECH|AD|U|N.L.|PŘ.N.L.
CZECH|AD|I|N.l.|Př.n.l.
CZECH|AD|L|n.l.|př.n.l.
CZECH|A.D.|U|N.L.|PŘ.N.L.
CZECH|A.D.|I|N.L.|PŘ.N.L.
CZECH|A.D.|L|n.l.|př.n.l.
DANISH|MONTH|U|JANUAR|FEBRUAR|MARTS|APRIL|MAJ|JUNI|JULI|AUGUST|SEPTEMBER|OKTOBER|NOVEMBER|DECEMBER
DANISH|MONTH|I|Januar|Februar|Marts|April|Maj|Juni|Juli|August|September|Oktober|November|December
DANISH|MONTH|L|januar|februar|marts|april|maj|juni|juli|august|september|oktober|november|december
DANISH|MON|U|JAN|FEB|MAR|APR|MAJ|JUN|JUL|AUG|SEP|OKT|NOV|DEC
DANISH|MON|I|Jan|Feb|Mar|Apr|Maj|Jun|Jul|Aug|Sep|Okt|Nov|Dec
DANISH|MON|L|jan|feb|mar|apr|maj|jun|jul|aug|sep|okt|nov|dec
DANISH|DAY|U|MANDAG|TIRSDAG|ONSDAG|TORSDAG|FREDAG|LØRDAG|SØNDAG
DANISH|DAY|I|Mandag|Tirsdag|Onsdag|Torsdag|Fredag|Lørdag|Søndag
DANISH|DAY|L|mandag|tirsdag|onsdag|torsdag|fredag|lørdag|søndag
DANISH|DY|U|MA|TI|ON|TO|FR|LØ|SØ
DANISH|DY|I|Ma|Ti|On|To|Fr|Lø|Sø
DANISH|DY|L|ma|ti|on|to|fr|lø|sø
DANISH|AM|U|AM|PM
DANISH|AM|I|Am|Pm
DANISH|AM|L|AM|PM
DANISH|A.M.|U|AM|PM
DANISH|A.M.|I|AM|PM
DANISH|A.M.|L|AM|PM
DANISH|AD|U|E.KR.|F.KR.
DANISH|AD|I|E.kr.|F.kr.
DANISH|AD|L|e.Kr.|f.Kr.
DANISH|A.D.|U|E.KR.|F.KR.
DANISH|A.D.|I|E.KR.|F.KR.
DANISH|A.D.|L|e.Kr.|f.Kr.
DARI|MONTH|U|جنوري|فبروري|مارچ|اپریل|می|جون|جولای|اګست|سپتمبر|اکتوبر|نومبر|دسمبر
DARI|MONTH|I|جنوري|فبروري|مارچ|اپریل|می|جون|جولای|اګست|سپتمبر|اکتوبر|نومبر|دسمبر
DARI|MONTH|L|جنوري|فبروري|مارچ|اپریل|می|جون|جولای|اګست|سپتمبر|اکتوبر|نومبر|دسمبر
DARI|MON|U|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
DARI|MON|I|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
DARI|MON|L|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
DARI|DAY|U|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
DARI|DAY|I|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
DARI|DAY|L|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
DARI|DY|U|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
DARI|DY|I|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
DARI|DY|L|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
DARI|AM|U|غ.م.|غ.و.
DARI|AM|I|غ.م.|غ.و.
DARI|AM|L|غ.م.|غ.و.
DARI|A.M.|U|غ.م.|غ.و.
DARI|A.M.|I|غ.م.|غ.و.
DARI|A.M.|L|غ.م.|غ.و.
DARI|AD|U|ق.م.|م.
DARI|AD|I|ق.م.|م.
DARI|AD|L|ق.م.|م.
DARI|A.D.|U|ق.م.|م.
DARI|A.D.|I|ق.م.|م.
DARI|A.D.|L|ق.م.|م.
DIVEHI|MONTH|U|ޖަނަވަރީ|ފެބްރުއަރީ|މާޗް|އޭޕްރިލް|މެއި|ޖޫން|ޖުލައި|އޯގަސްޓް|ސެޕްޓެމްބަރ|އޮކްޓޯބަރ|ނޮވެމްބަރ|ޑިސެމްބަރ
DIVEHI|MONTH|I|ޖަނަވަރީ|ފެބްރުއަރީ|މާޗް|އޭޕްރިލް|މެއި|ޖޫން|ޖުލައި|އޯގަސްޓް|ސެޕްޓެމްބަރ|އޮކްޓޯބަރ|ނޮވެމްބަރ|ޑިސެމްބަރ
DIVEHI|MONTH|L|ޖަނަވަރީ|ފެބްރުއަރީ|މާޗް|އޭޕްރިލް|މެއި|ޖޫން|ޖުލައި|އޯގަސްޓް|ސެޕްޓެމްބަރ|އޮކްޓޯބަރ|ނޮވެމްބަރ|ޑިސެމްބަރ
DIVEHI|MON|U|ޖަނަވަރީ|ފެބްރުއަރީ|މާޗް|އޭޕްރިލް|މެއި|ޖޫން|ޖުލައި|އޯގަސްޓް|ސެޕްޓެމްބަރ|އޮކްޓޯބަރ|ނޮވެމްބަރ|ޑިސެމްބަރ
DIVEHI|MON|I|ޖަނަވަރީ|ފެބްރުއަރީ|މާޗް|އޭޕްރިލް|މެއި|ޖޫން|ޖުލައި|އޯގަސްޓް|ސެޕްޓެމްބަރ|އޮކްޓޯބަރ|ނޮވެމްބަރ|ޑިސެމްބަރ
DIVEHI|MON|L|ޖަނަވަރީ|ފެބްރުއަރީ|މާޗް|އޭޕްރިލް|މެއި|ޖޫން|ޖުލައި|އޯގަސްޓް|ސެޕްޓެމްބަރ|އޮކްޓޯބަރ|ނޮވެމްބަރ|ޑިސެމްބަރ
DIVEHI|DAY|U|ހޯމަ|އަންގާރަ|ބުދަ|ބުރާސްފަތި|ހުކުރު|ހޮނިހިރު|އާދީއްތަ
DIVEHI|DAY|I|ހޯމަ|އަންގާރަ|ބުދަ|ބުރާސްފަތި|ހުކުރު|ހޮނިހިރު|އާދީއްތަ
DIVEHI|DAY|L|ހޯމަ|އަންގާރަ|ބުދަ|ބުރާސްފަތި|ހުކުރު|ހޮނިހިރު|އާދީއްތަ
DIVEHI|DY|U|ހޯމަ|އަންގާރަ|ބުދަ|ބުރާސްފަތި|ހުކުރު|ހޮނިހިރު|އާދީއްތަ
DIVEHI|DY|I|ހޯމަ|އަންގާރަ|ބުދަ|ބުރާސްފަތި|ހުކުރު|ހޮނިހިރު|އާދީއްތަ
DIVEHI|DY|L|ހޯމަ|އަންގާރަ|ބުދަ|ބުރާސްފަތި|ހުކުރު|ހޮނިހިރު|އާދީއްތަ
DIVEHI|AM|U|މކ|މފ
DIVEHI|AM|I|މކ|މފ
DIVEHI|AM|L|މކ|މފ
DIVEHI|A.M.|U|މކ|މފ
DIVEHI|A.M.|I|މކ|މފ
DIVEHI|A.M.|L|މކ|މފ
DIVEHI|AD|U|AD|BC
DIVEHI|AD|I|Ad|Bc
DIVEHI|AD|L|AD|BC
DIVEHI|A.D.|U|AD|BC
DIVEHI|A.D.|I|AD|BC
DIVEHI|A.D.|L|AD|BC
DUTCH|MONTH|U|JANUARI|FEBRUARI|MAART|APRIL|MEI|JUNI|JULI|AUGUSTUS|SEPTEMBER|OKTOBER|NOVEMBER|DECEMBER
DUTCH|MONTH|I|Januari|Februari|Maart|April|Mei|Juni|Juli|Augustus|September|Oktober|November|December
DUTCH|MONTH|L|januari|februari|maart|april|mei|juni|juli|augustus|september|oktober|november|december
DUTCH|MON|U|JAN|FEB|MRT|APR|MEI|JUN|JUL|AUG|SEP|OKT|NOV|DEC
DUTCH|MON|I|Jan|Feb|Mrt|Apr|Mei|Jun|Jul|Aug|Sep|Okt|Nov|Dec
DUTCH|MON|L|jan|feb|mrt|apr|mei|jun|jul|aug|sep|okt|nov|dec
DUTCH|DAY|U|MAANDAG|DINSDAG|WOENSDAG|DONDERDAG|VRIJDAG|ZATERDAG|ZONDAG
DUTCH|DAY|I|Maandag|Dinsdag|Woensdag|Donderdag|Vrijdag|Zaterdag|Zondag
DUTCH|DAY|L|maandag|dinsdag|woensdag|donderdag|vrijdag|zaterdag|zondag
DUTCH|DY|U|MA|DI|WO|DO|VR|ZA|ZO
DUTCH|DY|I|Ma|Di|Wo|Do|Vr|Za|Zo
DUTCH|DY|L|ma|di|wo|do|vr|za|zo
DUTCH|AM|U|AM|PM
DUTCH|AM|I|Am|Pm
DUTCH|AM|L|AM|PM
DUTCH|A.M.|U|AM|PM
DUTCH|A.M.|I|AM|PM
DUTCH|A.M.|L|AM|PM
DUTCH|AD|U|N.CHR.|V.CHR.
DUTCH|AD|I|N.chr.|V.chr.
DUTCH|AD|L|n.Chr.|v.Chr.
DUTCH|A.D.|U|N.CHR.|V.CHR.
DUTCH|A.D.|I|N.CHR.|V.CHR.
DUTCH|A.D.|L|n.Chr.|v.Chr.
EGYPTIAN|MONTH|U|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
EGYPTIAN|MONTH|I|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
EGYPTIAN|MONTH|L|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
EGYPTIAN|MON|U|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
EGYPTIAN|MON|I|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
EGYPTIAN|MON|L|يناير|فبراير|مارس|ابريل|مايو|يونيو|يوليو|اغسطس|سبتمبر|اكتوبر|نوفمبر|ديسمبر
EGYPTIAN|DAY|U|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
EGYPTIAN|DAY|I|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
EGYPTIAN|DAY|L|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
EGYPTIAN|DY|U|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
EGYPTIAN|DY|I|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
EGYPTIAN|DY|L|الاثنين|الثلاثاء|الاربعاء|الخميس|الجمعة|السبت|الاحد
EGYPTIAN|AM|U|ص|م
EGYPTIAN|AM|I|ص|م
EGYPTIAN|AM|L|ص|م
EGYPTIAN|A.M.|U|ص|م
EGYPTIAN|A.M.|I|ص|م
EGYPTIAN|A.M.|L|ص|م
EGYPTIAN|AD|U|م|ق.م
EGYPTIAN|AD|I|م|ق.م
EGYPTIAN|AD|L|م|ق.م
EGYPTIAN|A.D.|U|م|ق.م
EGYPTIAN|A.D.|I|م|ق.م
EGYPTIAN|A.D.|L|م|ق.م
ENGLISH|MONTH|U|JANUARY|FEBRUARY|MARCH|APRIL|MAY|JUNE|JULY|AUGUST|SEPTEMBER|OCTOBER|NOVEMBER|DECEMBER
ENGLISH|MONTH|I|January|February|March|April|May|June|July|August|September|October|November|December
ENGLISH|MONTH|L|january|february|march|april|may|june|july|august|september|october|november|december
ENGLISH|MON|U|JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEP|OCT|NOV|DEC
ENGLISH|MON|I|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec
ENGLISH|MON|L|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec
ENGLISH|DAY|U|MONDAY|TUESDAY|WEDNESDAY|THURSDAY|FRIDAY|SATURDAY|SUNDAY
ENGLISH|DAY|I|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday
ENGLISH|DAY|L|monday|tuesday|wednesday|thursday|friday|saturday|sunday
ENGLISH|DY|U|MON|TUE|WED|THU|FRI|SAT|SUN
ENGLISH|DY|I|Mon|Tue|Wed|Thu|Fri|Sat|Sun
ENGLISH|DY|L|mon|tue|wed|thu|fri|sat|sun
ENGLISH|AM|U|AM|PM
ENGLISH|AM|I|Am|Pm
ENGLISH|AM|L|AM|PM
ENGLISH|A.M.|U|AM|PM
ENGLISH|A.M.|I|AM|PM
ENGLISH|A.M.|L|AM|PM
ENGLISH|AD|U|AD|BC
ENGLISH|AD|I|Ad|Bc
ENGLISH|AD|L|AD|BC
ENGLISH|A.D.|U|AD|BC
ENGLISH|A.D.|I|AD|BC
ENGLISH|A.D.|L|AD|BC
ESTONIAN|MONTH|U|JAANUAR|VEEBRUAR|MÄRTS|APRILL|MAI|JUUNI|JUULI|AUGUST|SEPTEMBER|OKTOOBER|NOVEMBER|DETSEMBER
ESTONIAN|MONTH|I|Jaanuar|Veebruar|Märts|Aprill|Mai|Juuni|Juuli|August|September|Oktoober|November|Detsember
ESTONIAN|MONTH|L|jaanuar|veebruar|märts|aprill|mai|juuni|juuli|august|september|oktoober|november|detsember
ESTONIAN|MON|U|JAAN|VEEBR|MÄRTS|APR|MAI|JUUNI|JUULI|AUG|SEPT|OKT|NOV|DETS
ESTONIAN|MON|I|Jaan|Veebr|Märts|Apr|Mai|Juuni|Juuli|Aug|Sept|Okt|Nov|Dets
ESTONIAN|MON|L|jaan|veebr|märts|apr|mai|juuni|juuli|aug|sept|okt|nov|dets
ESTONIAN|DAY|U|ESMASPÄEV|TEISIPÄEV|KOLMAPÄEV|NELJAPÄEV|REEDE|LAUPÄEV|PÜHAPÄEV
ESTONIAN|DAY|I|Esmaspäev|Teisipäev|Kolmapäev|Neljapäev|Reede|Laupäev|Pühapäev
ESTONIAN|DAY|L|esmaspäev|teisipäev|kolmapäev|neljapäev|reede|laupäev|pühapäev
ESTONIAN|DY|U|E|T|K|N|R|L|P
ESTONIAN|DY|I|E|T|K|N|R|L|P
ESTONIAN|DY|L|E|T|K|N|R|L|P
ESTONIAN|AM|U|E.L.|P.L.
ESTONIAN|AM|I|E.l.|P.l.
ESTONIAN|AM|L|e.l.|p.l.
ESTONIAN|A.M.|U|E.L.|P.L.
ESTONIAN|A.M.|I|E.L.|P.L.
ESTONIAN|A.M.|L|e.l.|p.l.
ESTONIAN|AD|U|M.A.J|E.M.A
ESTONIAN|AD|I|M.a.j|E.m.a
ESTONIAN|AD|L|m.a.j|e.m.a
ESTONIAN|A.D.|U|M.A.J|E.M.A
ESTONIAN|A.D.|I|M.A.J|E.M.A
ESTONIAN|A.D.|L|m.a.j|e.m.a
FINNISH|MONTH|U|TAMMIKUU|HELMIKUU|MAALISKUU|HUHTIKUU|TOUKOKUU|KESÄKUU|HEINÄKUU|ELOKUU|SYYSKUU|LOKAKUU|MARRASKUU|JOULUKUU
FINNISH|MONTH|I|Tammikuu|Helmikuu|Maaliskuu|Huhtikuu|Toukokuu|Kesäkuu|Heinäkuu|Elokuu|Syyskuu|Lokakuu|Marraskuu|Joulukuu
FINNISH|MONTH|L|tammikuu|helmikuu|maaliskuu|huhtikuu|toukokuu|kesäkuu|heinäkuu|elokuu|syyskuu|lokakuu|marraskuu|joulukuu
FINNISH|MON|U|TAMMI|HELMI|MAALIS|HUHTI|TOUKO|KESÄ|HEINÄ|ELO|SYYS|LOKA|MARRAS|JOULU
FINNISH|MON|I|Tammi|Helmi|Maalis|Huhti|Touko|Kesä|Heinä|Elo|Syys|Loka|Marras|Joulu
FINNISH|MON|L|tammi|helmi|maalis|huhti|touko|kesä|heinä|elo|syys|loka|marras|joulu
FINNISH|DAY|U|MAANANTAI|TIISTAI|KESKIVIIKKO|TORSTAI|PERJANTAI|LAUANTAI|SUNNUNTAI
FINNISH|DAY|I|Maanantai|Tiistai|Keskiviikko|Torstai|Perjantai|Lauantai|Sunnuntai
FINNISH|DAY|L|maanantai|tiistai|keskiviikko|torstai|perjantai|lauantai|sunnuntai
FINNISH|DY|U|MA|TI|KE|TO|PE|LA|SU
FINNISH|DY|I|Ma|Ti|Ke|To|Pe|La|Su
FINNISH|DY|L|ma|ti|ke|to|pe|la|su
FINNISH|AM|U|AP.|IP.
FINNISH|AM|I|Ap.|Ip.
FINNISH|AM|L|ap.|ip.
FINNISH|A.M.|U|AP.|IP.
FINNISH|A.M.|I|AP.|IP.
FINNISH|A.M.|L|ap.|ip.
FINNISH|AD|U|JKR.|EKR.
FINNISH|AD|I|Jkr.|Ekr.
FINNISH|AD|L|jKr.|eKr.
FINNISH|A.D.|U|JKR.|EKR.
FINNISH|A.D.|I|JKR.|EKR.
FINNISH|A.D.|L|jKr.|eKr.
FRENCH|MONTH|U|JANVIER|FÉVRIER|MARS|AVRIL|MAI|JUIN|JUILLET|AOÛT|SEPTEMBRE|OCTOBRE|NOVEMBRE|DÉCEMBRE
FRENCH|MONTH|I|Janvier|Février|Mars|Avril|Mai|Juin|Juillet|Août|Septembre|Octobre|Novembre|Décembre
FRENCH|MONTH|L|janvier|février|mars|avril|mai|juin|juillet|août|septembre|octobre|novembre|décembre
FRENCH|MON|U|JANV.|FÉVR.|MARS|AVR.|MAI|JUIN|JUIL.|AOÛT|SEPT.|OCT.|NOV.|DÉC.
FRENCH|MON|I|Janv.|Févr.|Mars|Avr.|Mai|Juin|Juil.|Août|Sept.|Oct.|Nov.|Déc.
FRENCH|MON|L|janv.|févr.|mars|avr.|mai|juin|juil.|août|sept.|oct.|nov.|déc.
FRENCH|DAY|U|LUNDI|MARDI|MERCREDI|JEUDI|VENDREDI|SAMEDI|DIMANCHE
FRENCH|DAY|I|Lundi|Mardi|Mercredi|Jeudi|Vendredi|Samedi|Dimanche
FRENCH|DAY|L|lundi|mardi|mercredi|jeudi|vendredi|samedi|dimanche
FRENCH|DY|U|LUN.|MAR.|MER.|JEU.|VEN.|SAM.|DIM.
FRENCH|DY|I|Lun.|Mar.|Mer.|Jeu.|Ven.|Sam.|Dim.
FRENCH|DY|L|lun.|mar.|mer.|jeu.|ven.|sam.|dim.
FRENCH|AM|U|AM|PM
FRENCH|AM|I|Am|Pm
FRENCH|AM|L|AM|PM
FRENCH|A.M.|U|AM|PM
FRENCH|A.M.|I|AM|PM
FRENCH|A.M.|L|AM|PM
FRENCH|AD|U|APR.J.-C.|AV.J.-C.
FRENCH|AD|I|Apr.j.-C.|Av.j.-C.
FRENCH|AD|L|apr.J.-C.|av.J.-C.
FRENCH|A.D.|U|APR.J.-C.|AV.J.-C.
FRENCH|A.D.|I|APR.J.-C.|AV.J.-C.
FRENCH|A.D.|L|apr.J.-C.|av.J.-C.
GEORGIAN|MONTH|U|ᲘᲐᲜᲕᲐᲠᲘ|ᲗᲔᲑᲔᲠᲕᲐᲚᲘ|ᲛᲐᲠᲢᲘ|ᲐᲞᲠᲘᲚᲘ|ᲛᲐᲘᲡᲘ|ᲘᲕᲜᲘᲡᲘ|ᲘᲕᲚᲘᲡᲘ|ᲐᲒᲕᲘᲡᲢᲝ|ᲡᲔᲥᲢᲔᲛᲑᲔᲠᲘ|ᲝᲥᲢᲝᲛᲑᲔᲠᲘ|ᲜᲝᲔᲛᲑᲔᲠᲘ|ᲓᲔᲙᲔᲛᲑᲔᲠᲘ
GEORGIAN|MONTH|I|Იანვარი|Თებერვალი|Მარტი|Აპრილი|Მაისი|Ივნისი|Ივლისი|Აგვისტო|Სექტემბერი|Ოქტომბერი|Ნოემბერი|Დეკემბერი
GEORGIAN|MONTH|L|იანვარი|თებერვალი|მარტი|აპრილი|მაისი|ივნისი|ივლისი|აგვისტო|სექტემბერი|ოქტომბერი|ნოემბერი|დეკემბერი
GEORGIAN|MON|U|ᲘᲐᲜ|ᲗᲔᲑ|ᲛᲐᲠ|ᲐᲞᲠ|ᲛᲐᲘ|ᲘᲕᲜ|ᲘᲕᲚ|ᲐᲒᲕ|ᲡᲔᲥ|ᲝᲥᲢ|ᲜᲝᲔ|ᲓᲔᲙ
GEORGIAN|MON|I|Იან|Თებ|Მარ|Აპრ|Მაი|Ივნ|Ივლ|Აგვ|Სექ|Ოქტ|Ნოე|Დეკ
GEORGIAN|MON|L|იან|თებ|მარ|აპრ|მაი|ივნ|ივლ|აგვ|სექ|ოქტ|ნოე|დეკ
GEORGIAN|DAY|U|ᲝᲠᲨᲐᲑᲐᲗᲘ|ᲡᲐᲛᲨᲐᲑᲐᲗᲘ|ᲝᲗᲮᲨᲐᲑᲐᲗᲘ|ᲮᲣᲗᲨᲐᲑᲐᲗᲘ|ᲞᲐᲠᲐᲡᲙᲔᲕᲘ|ᲨᲐᲑᲐᲗᲘ|ᲙᲕᲘᲠᲐ
GEORGIAN|DAY|I|Ორშაბათი|Სამშაბათი|Ოთხშაბათი|Ხუთშაბათი|Პარასკევი|Შაბათი|Კვირა
GEORGIAN|DAY|L|ორშაბათი|სამშაბათი|ოთხშაბათი|ხუთშაბათი|პარასკევი|შაბათი|კვირა
GEORGIAN|DY|U|ᲝᲠᲨ|ᲡᲐᲛ|ᲝᲗᲮ|ᲮᲣᲗ|ᲞᲐᲠ|ᲨᲐᲑ|ᲙᲕᲘ
GEORGIAN|DY|I|Ორშ|Სამ|Ოთხ|Ხუთ|Პარ|Შაბ|Კვი
GEORGIAN|DY|L|ორშ|სამ|ოთხ|ხუთ|პარ|შაბ|კვი
GEORGIAN|AM|U|AM|PM
GEORGIAN|AM|I|Am|Pm
GEORGIAN|AM|L|AM|PM
GEORGIAN|A.M.|U|AM|PM
GEORGIAN|A.M.|I|AM|PM
GEORGIAN|A.M.|L|AM|PM
GEORGIAN|AD|U|ᲐᲮ. Წ.|ᲫᲕ. Წ.
GEORGIAN|AD|I|Ახ. Წ.|Ძვ. Წ.
GEORGIAN|AD|L|ახ. წ.|ძვ. წ.
GEORGIAN|A.D.|U|ᲐᲮ. Წ.|ᲫᲕ. Წ.
GEORGIAN|A.D.|I|ᲐᲮ. Წ.|ᲫᲕ. Წ.
GEORGIAN|A.D.|L|ახ. წ.|ძვ. წ.
GERMAN|MONTH|U|JANUAR|FEBRUAR|MÄRZ|APRIL|MAI|JUNI|JULI|AUGUST|SEPTEMBER|OKTOBER|NOVEMBER|DEZEMBER
GERMAN|MONTH|I|Januar|Februar|März|April|Mai|Juni|Juli|August|September|Oktober|November|Dezember
GERMAN|MONTH|L|januar|februar|märz|april|mai|juni|juli|august|september|oktober|november|dezember
GERMAN|MON|U|JAN|FEB|MRZ|APR|MAI|JUN|JUL|AUG|SEP|OKT|NOV|DEZ
GERMAN|MON|I|Jan|Feb|Mrz|Apr|Mai|Jun|Jul|Aug|Sep|Okt|Nov|Dez
GERMAN|MON|L|jan|feb|mrz|apr|mai|jun|jul|aug|sep|okt|nov|dez
GERMAN|DAY|U|MONTAG|DIENSTAG|MITTWOCH|DONNERSTAG|FREITAG|SAMSTAG|SONNTAG
GERMAN|DAY|I|Montag|Dienstag|Mittwoch|Donnerstag|Freitag|Samstag|Sonntag
GERMAN|DAY|L|montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonntag
GERMAN|DY|U|MO|DI|MI|DO|FR|SA|SO
GERMAN|DY|I|Mo|Di|Mi|Do|Fr|Sa|So
GERMAN|DY|L|mo|di|mi|do|fr|sa|so
GERMAN|AM|U|AM|PM
GERMAN|AM|I|Am|Pm
GERMAN|AM|L|AM|PM
GERMAN|A.M.|U|AM|PM
GERMAN|A.M.|I|AM|PM
GERMAN|A.M.|L|AM|PM
GERMAN|AD|U|N.CHR.|V.CHR.
GERMAN|AD|I|N.chr.|V.chr.
GERMAN|AD|L|n.Chr.|v.Chr.
GERMAN|A.D.|U|N.CHR.|V.CHR.
GERMAN|A.D.|I|N.CHR.|V.CHR.
GERMAN|A.D.|L|n.Chr.|v.Chr.
GERMAN DIN|MONTH|U|JANUAR|FEBRUAR|MÄRZ|APRIL|MAI|JUNI|JULI|AUGUST|SEPTEMBER|OKTOBER|NOVEMBER|DEZEMBER
GERMAN DIN|MONTH|I|Januar|Februar|März|April|Mai|Juni|Juli|August|September|Oktober|November|Dezember
GERMAN DIN|MONTH|L|januar|februar|märz|april|mai|juni|juli|august|september|oktober|november|dezember
GERMAN DIN|MON|U|JAN|FEB|MRZ|APR|MAI|JUN|JUL|AUG|SEP|OKT|NOV|DEZ
GERMAN DIN|MON|I|Jan|Feb|Mrz|Apr|Mai|Jun|Jul|Aug|Sep|Okt|Nov|Dez
GERMAN DIN|MON|L|jan|feb|mrz|apr|mai|jun|jul|aug|sep|okt|nov|dez
GERMAN DIN|DAY|U|MONTAG|DIENSTAG|MITTWOCH|DONNERSTAG|FREITAG|SAMSTAG|SONNTAG
GERMAN DIN|DAY|I|Montag|Dienstag|Mittwoch|Donnerstag|Freitag|Samstag|Sonntag
GERMAN DIN|DAY|L|montag|dienstag|mittwoch|donnerstag|freitag|samstag|sonntag
GERMAN DIN|DY|U|MO|DI|MI|DO|FR|SA|SO
GERMAN DIN|DY|I|Mo|Di|Mi|Do|Fr|Sa|So
GERMAN DIN|DY|L|mo|di|mi|do|fr|sa|so
GERMAN DIN|AM|U|AM|PM
GERMAN DIN|AM|I|Am|Pm
GERMAN DIN|AM|L|AM|PM
GERMAN DIN|A.M.|U|AM|PM
GERMAN DIN|A.M.|I|AM|PM
GERMAN DIN|A.M.|L|AM|PM
GERMAN DIN|AD|U|N.CHR.|V.CHR.
GERMAN DIN|AD|I|N.chr.|V.chr.
GERMAN DIN|AD|L|n.Chr.|v.Chr.
GERMAN DIN|A.D.|U|N.CHR.|V.CHR.
GERMAN DIN|A.D.|I|N.CHR.|V.CHR.
GERMAN DIN|A.D.|L|n.Chr.|v.Chr.
GREEK|MONTH|U|ΙΑΝΟΥΆΡΙΟΣ|ΦΕΒΡΟΥΆΡΙΟΣ|ΜΆΡΤΙΟΣ|ΑΠΡΊΛΙΟΣ|ΜΆΙΟΣ|ΙΟΎΝΙΟΣ|ΙΟΎΛΙΟΣ|ΑΎΓΟΥΣΤΟΣ|ΣΕΠΤΈΜΒΡΙΟΣ|ΟΚΤΏΒΡΙΟΣ|ΝΟΈΜΒΡΙΟΣ|ΔΕΚΈΜΒΡΙΟΣ
GREEK|MONTH|I|Ιανουάριος|Φεβρουάριος|Μάρτιος|Απρίλιος|Μάιος|Ιούνιος|Ιούλιος|Αύγουστος|Σεπτέμβριος|Οκτώβριος|Νοέμβριος|Δεκέμβριος
GREEK|MONTH|L|ιανουάριος|φεβρουάριος|μάρτιος|απρίλιος|μάιος|ιούνιος|ιούλιος|αύγουστος|σεπτέμβριος|οκτώβριος|νοέμβριος|δεκέμβριος
GREEK|MON|U|ΙΑΝ|ΦΕΒ|ΜΑΡ|ΑΠΡ|ΜΑΪ|ΙΟΥΝ|ΙΟΥΛ|ΑΥΓ|ΣΕΠ|ΟΚΤ|ΝΟΕ|ΔΕΚ
GREEK|MON|I|Ιαν|Φεβ|Μαρ|Απρ|Μαϊ|Ιουν|Ιουλ|Αυγ|Σεπ|Οκτ|Νοε|Δεκ
GREEK|MON|L|ιαν|φεβ|μαρ|απρ|μαϊ|ιουν|ιουλ|αυγ|σεπ|οκτ|νοε|δεκ
GREEK|DAY|U|ΔΕΥΤΈΡΑ|ΤΡΊΤΗ|ΤΕΤΆΡΤΗ|ΠΈΜΠΤΗ|ΠΑΡΑΣΚΕΥΉ|ΣΆΒΒΑΤΟ|ΚΥΡΙΑΚΉ
GREEK|DAY|I|Δευτέρα|Τρίτη|Τετάρτη|Πέμπτη|Παρασκευή|Σάββατο|Κυριακή
GREEK|DAY|L|δευτέρα|τρίτη|τετάρτη|πέμπτη|παρασκευή|σάββατο|κυριακή
GREEK|DY|U|ΔΕΥ|ΤΡ|ΤΕΤ|ΠΕΜ|ΠΑΡ|ΣΑΒ|ΚΥΡ
GREEK|DY|I|Δευ|Τρ|Τετ|Πεμ|Παρ|Σαβ|Κυρ
GREEK|DY|L|δευ|τρ|τετ|πεμ|παρ|σαβ|κυρ
GREEK|AM|U|ΠΜ|ΜΜ
GREEK|AM|I|Πμ|Μμ
GREEK|AM|L|πμ|μμ
GREEK|A.M.|U|ΠΜ|ΜΜ
GREEK|A.M.|I|ΠΜ|ΜΜ
GREEK|A.M.|L|πμ|μμ
GREEK|AD|U|Μ(|Π(
GREEK|AD|I|Μ(|Π(
GREEK|AD|L|μ(|π(
GREEK|A.D.|U|Μ(|Π(
GREEK|A.D.|I|Μ(|Π(
GREEK|A.D.|L|μ(|π(
GUJARATI|MONTH|U|જાન્યુવારી|ફેબ્રુવારી|માર્ચ|એપ્રિલ|મે|જૂન|જુલાઇ|ઑગષ્ટ|સપ્ટેમ્બર|ઑક્ટોબર|નવેમ્બર|ડિસેમ્બર
GUJARATI|MONTH|I|જાન્યુવારી|ફેબ્રુવારી|માર્ચ|એપ્રિલ|મે|જૂન|જુલાઇ|ઑગષ્ટ|સપ્ટેમ્બર|ઑક્ટોબર|નવેમ્બર|ડિસેમ્બર
GUJARATI|MONTH|L|જાન્યુવારી|ફેબ્રુવારી|માર્ચ|એપ્રિલ|મે|જૂન|જુલાઇ|ઑગષ્ટ|સપ્ટેમ્બર|ઑક્ટોબર|નવેમ્બર|ડિસેમ્બર
GUJARATI|MON|U|જાન્યુવારી|ફેબ્રુવારી|માર્ચ|એપ્રિલ|મે|જૂન|જુલાઇ|ઑગષ્ટ|સપ્ટેમ્બર|ઑક્ટોબર|નવેમ્બર|ડિસેમ્બર
GUJARATI|MON|I|જાન્યુવારી|ફેબ્રુવારી|માર્ચ|એપ્રિલ|મે|જૂન|જુલાઇ|ઑગષ્ટ|સપ્ટેમ્બર|ઑક્ટોબર|નવેમ્બર|ડિસેમ્બર
GUJARATI|MON|L|જાન્યુવારી|ફેબ્રુવારી|માર્ચ|એપ્રિલ|મે|જૂન|જુલાઇ|ઑગષ્ટ|સપ્ટેમ્બર|ઑક્ટોબર|નવેમ્બર|ડિસેમ્બર
GUJARATI|DAY|U|સોમવાર|મંગળવાર|બુધવાર|ગુરુવાર|શુક્રવાર|શનિવાર|રવિવાર
GUJARATI|DAY|I|સોમવાર|મંગળવાર|બુધવાર|ગુરુવાર|શુક્રવાર|શનિવાર|રવિવાર
GUJARATI|DAY|L|સોમવાર|મંગળવાર|બુધવાર|ગુરુવાર|શુક્રવાર|શનિવાર|રવિવાર
GUJARATI|DY|U|સોમ|મંગળ|બુધ|ગુરુ|શુક્ર|શનિ|રવિ
GUJARATI|DY|I|સોમ|મંગળ|બુધ|ગુરુ|શુક્ર|શનિ|રવિ
GUJARATI|DY|L|સોમ|મંગળ|બુધ|ગુરુ|શુક્ર|શનિ|રવિ
GUJARATI|AM|U|પૂર્વ મધ્યાહ્ન|ઉત્તર મધ્યાહ્ન
GUJARATI|AM|I|પૂર્વ મધ્યાહ્ન|ઉત્તર મધ્યાહ્ન
GUJARATI|AM|L|પૂર્વ મધ્યાહ્ન|ઉત્તર મધ્યાહ્ન
GUJARATI|A.M.|U|પૂર્વ મધ્યાહ્ન|ઉત્તર મધ્યાહ્ન
GUJARATI|A.M.|I|પૂર્વ મધ્યાહ્ન|ઉત્તર મધ્યાહ્ન
GUJARATI|A.M.|L|પૂર્વ મધ્યાહ્ન|ઉત્તર મધ્યાહ્ન
GUJARATI|AD|U|ઇ.|ઇ.પુ.
GUJARATI|AD|I|ઇ.|ઇ.પુ.
GUJARATI|AD|L|ઇ.|ઇ.પુ.
GUJARATI|A.D.|U|ઇ.|ઇ.પુ.
GUJARATI|A.D.|I|ઇ.|ઇ.પુ.
GUJARATI|A.D.|L|ઇ.|ઇ.પુ.
HEBREW|MONTH|U|ינואר|פברואר|מרץ|אפריל|מאי|יוני|יולי|אוגוסט|ספטמבר|אוקטובר|נובמבר|דצמבר
HEBREW|MONTH|I|ינואר|פברואר|מרץ|אפריל|מאי|יוני|יולי|אוגוסט|ספטמבר|אוקטובר|נובמבר|דצמבר
HEBREW|MONTH|L|ינואר|פברואר|מרץ|אפריל|מאי|יוני|יולי|אוגוסט|ספטמבר|אוקטובר|נובמבר|דצמבר
HEBREW|MON|U|ינואר|פברואר|מרץ|אפריל|מאי|יוני|יולי|אוגוסט|ספטמבר|אוקטובר|נובמבר|דצמבר
HEBREW|MON|I|ינואר|פברואר|מרץ|אפריל|מאי|יוני|יולי|אוגוסט|ספטמבר|אוקטובר|נובמבר|דצמבר
HEBREW|MON|L|ינואר|פברואר|מרץ|אפריל|מאי|יוני|יולי|אוגוסט|ספטמבר|אוקטובר|נובמבר|דצמבר
HEBREW|DAY|U|יום שני|יום שלישי|יום רביעי|יום חמישי|יום שישי|שבת|יום ראשון
HEBREW|DAY|I|יום שני|יום שלישי|יום רביעי|יום חמישי|יום שישי|שבת|יום ראשון
HEBREW|DAY|L|יום שני|יום שלישי|יום רביעי|יום חמישי|יום שישי|שבת|יום ראשון
HEBREW|DY|U|ב|ג|ד|ה|ו|ש|א
HEBREW|DY|I|ב|ג|ד|ה|ו|ש|א
HEBREW|DY|L|ב|ג|ד|ה|ו|ש|א
HEBREW|AM|U|AM|PM
HEBREW|AM|I|Am|Pm
HEBREW|AM|L|AM|PM
HEBREW|A.M.|U|AM|PM
HEBREW|A.M.|I|AM|PM
HEBREW|A.M.|L|AM|PM
HEBREW|AD|U||לפנה"ס
HEBREW|AD|I||לפנה"ס
HEBREW|AD|L||לפנה"ס
HEBREW|A.D.|U||לפנה"ס
HEBREW|A.D.|I||לפנה"ס
HEBREW|A.D.|L||לפנה"ס
HINDI|MONTH|U|जनवरी|फरवरी|मार्च|अप्रैल|मई|जून|जुलाई|अगस्त|सितम्बर|अक्टूबर|नवम्बर|दिसम्बर
HINDI|MONTH|I|जनवरी|फरवरी|मार्च|अप्रैल|मई|जून|जुलाई|अगस्त|सितम्बर|अक्टूबर|नवम्बर|दिसम्बर
HINDI|MONTH|L|जनवरी|फरवरी|मार्च|अप्रैल|मई|जून|जुलाई|अगस्त|सितम्बर|अक्टूबर|नवम्बर|दिसम्बर
HINDI|MON|U|जनवरी|फरवरी|मार्च|अप्रैल|मई|जून|जुलाई|अगस्त|सितम्बर|अक्टूबर|नवम्बर|दिसम्बर
HINDI|MON|I|जनवरी|फरवरी|मार्च|अप्रैल|मई|जून|जुलाई|अगस्त|सितम्बर|अक्टूबर|नवम्बर|दिसम्बर
HINDI|MON|L|जनवरी|फरवरी|मार्च|अप्रैल|मई|जून|जुलाई|अगस्त|सितम्बर|अक्टूबर|नवम्बर|दिसम्बर
HINDI|DAY|U|सोमवार|मंगलवार|बुधवार|गुरूवार|शुक्रवार|शनिवार|रविवार
HINDI|DAY|I|सोमवार|मंगलवार|बुधवार|गुरूवार|शुक्रवार|शनिवार|रविवार
HINDI|DAY|L|सोमवार|मंगलवार|बुधवार|गुरूवार|शुक्रवार|शनिवार|रविवार
HINDI|DY|U|सोम|मंगल|बुध|गुरू|शुक्र|शनि|रवि
HINDI|DY|I|सोम|मंगल|बुध|गुरू|शुक्र|शनि|रवि
HINDI|DY|L|सोम|मंगल|बुध|गुरू|शुक्र|शनि|रवि
HINDI|AM|U|प्रातः|सायः
HINDI|AM|I|प्रातः|सायः
HINDI|AM|L|प्रातः|सायः
HINDI|A.M.|U|प्रातः|सायः
HINDI|A.M.|I|प्रातः|सायः
HINDI|A.M.|L|प्रातः|सायः
HINDI|AD|U|सन|ईसापूर
HINDI|AD|I|सन|ईसापूर
HINDI|AD|L|सन|ईसापूर
HINDI|A.D.|U|सन|ईसापूर
HINDI|A.D.|I|सन|ईसापूर
HINDI|A.D.|L|सन|ईसापूर
HUNGARIAN|MONTH|U|JANUÁR|FEBRUÁR|MÁRCIUS|ÁPRILIS|MÁJUS|JÚNIUS|JÚLIUS|AUGUSZTUS|SZEPTEMBER|OKTÓBER|NOVEMBER|DECEMBER
HUNGARIAN|MONTH|I|Január|Február|Március|Április|Május|Június|Július|Augusztus|Szeptember|Október|November|December
HUNGARIAN|MONTH|L|január|február|március|április|május|június|július|augusztus|szeptember|október|november|december
HUNGARIAN|MON|U|JAN.|FEBR.|MÁRC.|ÁPR.|MÁJ.|JÚN.|JÚL.|AUG.|SZEPT.|OKT.|NOV.|DEC.
HUNGARIAN|MON|I|Jan.|Febr.|Márc.|Ápr.|Máj.|Jún.|Júl.|Aug.|Szept.|Okt.|Nov.|Dec.
HUNGARIAN|MON|L|jan.|febr.|márc.|ápr.|máj.|jún.|júl.|aug.|szept.|okt.|nov.|dec.
HUNGARIAN|DAY|U|HÉTFŐ|KEDD|SZERDA|CSÜTÖRTÖK|PÉNTEK|SZOMBAT|VASÁRNAP
HUNGARIAN|DAY|I|Hétfő|Kedd|Szerda|Csütörtök|Péntek|Szombat|Vasárnap
HUNGARIAN|DAY|L|hétfő|kedd|szerda|csütörtök|péntek|szombat|vasárnap
HUNGARIAN|DY|U|H.|K.|SZE|CS.|P.|SZO|V.
HUNGARIAN|DY|I|H.|K.|Sze|Cs.|P.|Szo|V.
HUNGARIAN|DY|L|h.|k.|sze|cs.|p.|szo|v.
HUNGARIAN|AM|U|DE.|DU.
HUNGARIAN|AM|I|De.|Du.
HUNGARIAN|AM|L|de.|du.
HUNGARIAN|A.M.|U|DE.|DU.
HUNGARIAN|A.M.|I|DE.|DU.
HUNGARIAN|A.M.|L|de.|du.
HUNGARIAN|AD|U|I.SZ.|I.E.
HUNGARIAN|AD|I|I.sz.|I.e.
HUNGARIAN|AD|L|i.sz.|i.e.
HUNGARIAN|A.D.|U|I.SZ.|I.E.
HUNGARIAN|A.D.|I|I.SZ.|I.E.
HUNGARIAN|A.D.|L|i.sz.|i.e.
ICELANDIC|MONTH|U|JANÚAR|FEBRÚAR|MARS|APRÍL|MAÍ|JÚNÍ|JÚLÍ|ÁGÚST|SEPTEMBER|OKTÓBER|NÓVEMBER|DESEMBER
ICELANDIC|MONTH|I|Janúar|Febrúar|Mars|Apríl|Maí|Júní|Júlí|Ágúst|September|Október|Nóvember|Desember
ICELANDIC|MONTH|L|janúar|febrúar|mars|apríl|maí|júní|júlí|ágúst|september|október|nóvember|desember
ICELANDIC|MON|U|JAN|FEB|MAR|APR|MAÍ|JÚN|JÚL|ÁGÚ|SEP|OKT|NÓV|DES
ICELANDIC|MON|I|Jan|Feb|Mar|Apr|Maí|Jún|Júl|Ágú|Sep|Okt|Nóv|Des
ICELANDIC|MON|L|jan|feb|mar|apr|maí|jún|júl|ágú|sep|okt|nóv|des
ICELANDIC|DAY|U|MÁNUDAGUR|ÞRIÐJUDAGUR|MIÐVIKUDAGUR|FIMMTUDAGUR|FÖSTUDAGUR|LAUGARDAGUR|SUNNUDAGUR
ICELANDIC|DAY|I|Mánudagur|Þriðjudagur|Miðvikudagur|Fimmtudagur|Föstudagur|Laugardagur|Sunnudagur
ICELANDIC|DAY|L|mánudagur|þriðjudagur|miðvikudagur|fimmtudagur|föstudagur|laugardagur|sunnudagur
ICELANDIC|DY|U|MÁN|ÞRI|MIÐ|FIM|FÖS|LAU|SUN
ICELANDIC|DY|I|Mán|Þri|Mið|Fim|Fös|Lau|Sun
ICELANDIC|DY|L|mán|þri|mið|fim|fös|lau|sun
ICELANDIC|AM|U|F.H.|E.H.
ICELANDIC|AM|I|F.h.|E.h.
ICELANDIC|AM|L|f.h.|e.h.
ICELANDIC|A.M.|U|F.H.|E.H.
ICELANDIC|A.M.|I|F.H.|E.H.
ICELANDIC|A.M.|L|f.h.|e.h.
ICELANDIC|AD|U|E.KR.|F.KR.
ICELANDIC|AD|I|E.kr.|F.kr.
ICELANDIC|AD|L|e.Kr.|f.Kr.
ICELANDIC|A.D.|U|E.KR.|F.KR.
ICELANDIC|A.D.|I|E.KR.|F.KR.
ICELANDIC|A.D.|L|e.Kr.|f.Kr.
INDONESIAN|MONTH|U|JANUARI|FEBRUARI|MARET|APRIL|MEI|JUNI|JULI|AGUSTUS|SEPTEMBER|OKTOBER|NOVEMBER|DESEMBER
INDONESIAN|MONTH|I|Januari|Februari|Maret|April|Mei|Juni|Juli|Agustus|September|Oktober|November|Desember
INDONESIAN|MONTH|L|januari|februari|maret|april|mei|juni|juli|agustus|september|oktober|november|desember
INDONESIAN|MON|U|JAN|FEB|MAR|APR|MEI|JUN|JUL|AGT|SEP|OKT|NOV|DES
INDONESIAN|MON|I|Jan|Feb|Mar|Apr|Mei|Jun|Jul|Agt|Sep|Okt|Nov|Des
INDONESIAN|MON|L|jan|feb|mar|apr|mei|jun|jul|agt|sep|okt|nov|des
INDONESIAN|DAY|U|SENIN|SELASA|RABU|KAMIS|JUMAT|SABTU|MINGGU
INDONESIAN|DAY|I|Senin|Selasa|Rabu|Kamis|Jumat|Sabtu|Minggu
INDONESIAN|DAY|L|senin|selasa|rabu|kamis|jumat|sabtu|minggu
INDONESIAN|DY|U|SEN|SEL|RAB|KAM|JUM|SAB|MIN
INDONESIAN|DY|I|Sen|Sel|Rab|Kam|Jum|Sab|Min
INDONESIAN|DY|L|sen|sel|rab|kam|jum|sab|min
INDONESIAN|AM|U|PAGI|MALAM
INDONESIAN|AM|I|Pagi|Malam
INDONESIAN|AM|L|pagi|malam
INDONESIAN|A.M.|U|PAGI|MALAM
INDONESIAN|A.M.|I|PAGI|MALAM
INDONESIAN|A.M.|L|pagi|malam
INDONESIAN|AD|U|M|SM
INDONESIAN|AD|I|M|Sm
INDONESIAN|AD|L|M|SM
INDONESIAN|A.D.|U|M|SM
INDONESIAN|A.D.|I|M|SM
INDONESIAN|A.D.|L|M|SM
IRISH|MONTH|U|EANÁIR|FEABHRA|MÁRTA|AIBREÁN|BEALTAINE|MEITHEAMH|IÚIL|LÚNASA|MEÁN FÓMHAIR|DEIREADH FÓMHAIR|SAMHAIN|NOLLAIG
IRISH|MONTH|I|Eanáir|Feabhra|Márta|Aibreán|Bealtaine|Meitheamh|Iúil|Lúnasa|Meán Fómhair|Deireadh Fómhair|Samhain|Nollaig
IRISH|MONTH|L|Eanáir|Feabhra|Márta|Aibreán|Bealtaine|Meitheamh|Iúil|Lúnasa|Meán Fómhair|Deireadh Fómhair|Samhain|Nollaig
IRISH|MON|U|EAN|FEABH|MÁRTA|AIB|BEAL|MEITH|IÚIL|LÚN|MFÓMH|DFÓMH|SAMH|NOLL
IRISH|MON|I|Ean|Feabh|Márta|Aib|Beal|Meith|Iúil|Lún|Mfómh|Dfómh|Samh|Noll
IRISH|MON|L|Ean|Feabh|Márta|Aib|Beal|Meith|Iúil|Lún|MFómh|DFómh|Samh|Noll
IRISH|DAY|U|DÉ LUAIN|DÉ MÁIRT|DÉ CÉADAOIN|DÉARDAOIN|DÉ HAOINE|DÉ SATHAIRN|DÉ DOMHNAIGH
IRISH|DAY|I|Dé Luain|Dé Máirt|Dé Céadaoin|Déardaoin|Dé Haoine|Dé Sathairn|Dé Domhnaigh
IRISH|DAY|L|Dé Luain|Dé Máirt|Dé Céadaoin|Déardaoin|Dé hAoine|Dé Sathairn|Dé Domhnaigh
IRISH|DY|U|LUAN|MÁIRT|CÉAD|DÉAR|AOINE|SATH|DOMH
IRISH|DY|I|Luan|Máirt|Céad|Déar|Aoine|Sath|Domh
IRISH|DY|L|Luan|Máirt|Céad|Déar|Aoine|Sath|Domh
IRISH|AM|U|A.M.|P.M.
IRISH|AM|I|A.m.|P.m.
IRISH|AM|L|a.m.|p.m.
IRISH|A.M.|U|A.M.|P.M.
IRISH|A.M.|I|A.M.|P.M.
IRISH|A.M.|L|a.m.|p.m.
IRISH|AD|U|AD|RC
IRISH|AD|I|Ad|Rc
IRISH|AD|L|AD|RC
IRISH|A.D.|U|AD|RC
IRISH|A.D.|I|AD|RC
IRISH|A.D.|L|AD|RC
ITALIAN|MONTH|U|GENNAIO|FEBBRAIO|MARZO|APRILE|MAGGIO|GIUGNO|LUGLIO|AGOSTO|SETTEMBRE|OTTOBRE|NOVEMBRE|DICEMBRE
ITALIAN|MONTH|I|Gennaio|Febbraio|Marzo|Aprile|Maggio|Giugno|Luglio|Agosto|Settembre|Ottobre|Novembre|Dicembre
ITALIAN|MONTH|L|gennaio|febbraio|marzo|aprile|maggio|giugno|luglio|agosto|settembre|ottobre|novembre|dicembre
ITALIAN|MON|U|GEN|FEB|MAR|APR|MAG|GIU|LUG|AGO|SET|OTT|NOV|DIC
ITALIAN|MON|I|Gen|Feb|Mar|Apr|Mag|Giu|Lug|Ago|Set|Ott|Nov|Dic
ITALIAN|MON|L|gen|feb|mar|apr|mag|giu|lug|ago|set|ott|nov|dic
ITALIAN|DAY|U|LUNEDÌ|MARTEDÌ|MERCOLEDÌ|GIOVEDÌ|VENERDÌ|SABATO|DOMENICA
ITALIAN|DAY|I|Lunedì|Martedì|Mercoledì|Giovedì|Venerdì|Sabato|Domenica
ITALIAN|DAY|L|lunedì|martedì|mercoledì|giovedì|venerdì|sabato|domenica
ITALIAN|DY|U|LUN|MAR|MER|GIO|VEN|SAB|DOM
ITALIAN|DY|I|Lun|Mar|Mer|Gio|Ven|Sab|Dom
ITALIAN|DY|L|lun|mar|mer|gio|ven|sab|dom
ITALIAN|AM|U|AM|PM
ITALIAN|AM|I|Am|Pm
ITALIAN|AM|L|AM|PM
ITALIAN|A.M.|U|AM|PM
ITALIAN|A.M.|I|AM|PM
ITALIAN|A.M.|L|AM|PM
ITALIAN|AD|U|DC|AC
ITALIAN|AD|I|Dc|Ac
ITALIAN|AD|L|DC|AC
ITALIAN|A.D.|U|DC|AC
ITALIAN|A.D.|I|DC|AC
ITALIAN|A.D.|L|DC|AC
JAPANESE|MONTH|U|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
JAPANESE|MONTH|I|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
JAPANESE|MONTH|L|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
JAPANESE|MON|U|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
JAPANESE|MON|I|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
JAPANESE|MON|L|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
JAPANESE|DAY|U|月曜日|火曜日|水曜日|木曜日|金曜日|土曜日|日曜日
JAPANESE|DAY|I|月曜日|火曜日|水曜日|木曜日|金曜日|土曜日|日曜日
JAPANESE|DAY|L|月曜日|火曜日|水曜日|木曜日|金曜日|土曜日|日曜日
JAPANESE|DY|U|月|火|水|木|金|土|日
JAPANESE|DY|I|月|火|水|木|金|土|日
JAPANESE|DY|L|月|火|水|木|金|土|日
JAPANESE|AM|U|午前|午後
JAPANESE|AM|I|午前|午後
JAPANESE|AM|L|午前|午後
JAPANESE|A.M.|U|午前|午後
JAPANESE|A.M.|I|午前|午後
JAPANESE|A.M.|L|午前|午後
JAPANESE|AD|U|西暦|紀元前
JAPANESE|AD|I|西暦|紀元前
JAPANESE|AD|L|西暦|紀元前
JAPANESE|A.D.|U|西暦|紀元前
JAPANESE|A.D.|I|西暦|紀元前
JAPANESE|A.D.|L|西暦|紀元前
KANNADA|MONTH|U|ಜನವರಿ|ಫೆಬ್ರವರಿ|ಮಾರ್ಚ್|ಏಪ್ರಿಲ್|ಮೇ|ಜೂನ್|ಜುಲೈ|ಅಗಸ್ಟ್|ಸೆಪ್ಟಂಬರ್|ಅಕ್ಟೋಬರ್|ನವೆಂಬರ್|ಡಿಸೆಂಬರ್
KANNADA|MONTH|I|ಜನವರಿ|ಫೆಬ್ರವರಿ|ಮಾರ್ಚ್|ಏಪ್ರಿಲ್|ಮೇ|ಜೂನ್|ಜುಲೈ|ಅಗಸ್ಟ್|ಸೆಪ್ಟಂಬರ್|ಅಕ್ಟೋಬರ್|ನವೆಂಬರ್|ಡಿಸೆಂಬರ್
KANNADA|MONTH|L|ಜನವರಿ|ಫೆಬ್ರವರಿ|ಮಾರ್ಚ್|ಏಪ್ರಿಲ್|ಮೇ|ಜೂನ್|ಜುಲೈ|ಅಗಸ್ಟ್|ಸೆಪ್ಟಂಬರ್|ಅಕ್ಟೋಬರ್|ನವೆಂಬರ್|ಡಿಸೆಂಬರ್
KANNADA|MON|U|ಜನವರಿ|ಫೆಬ್ರವರಿ|ಮಾರ್ಚ್|ಏಪ್ರಿಲ್|ಮೇ|ಜೂನ್|ಜುಲೈ|ಅಗಸ್ಟ್|ಸೆಪ್ಟಂಬರ್|ಅಕ್ಟೋಬರ್|ನವೆಂಬರ್|ಡಿಸೆಂಬರ್
KANNADA|MON|I|ಜನವರಿ|ಫೆಬ್ರವರಿ|ಮಾರ್ಚ್|ಏಪ್ರಿಲ್|ಮೇ|ಜೂನ್|ಜುಲೈ|ಅಗಸ್ಟ್|ಸೆಪ್ಟಂಬರ್|ಅಕ್ಟೋಬರ್|ನವೆಂಬರ್|ಡಿಸೆಂಬರ್
KANNADA|MON|L|ಜನವರಿ|ಫೆಬ್ರವರಿ|ಮಾರ್ಚ್|ಏಪ್ರಿಲ್|ಮೇ|ಜೂನ್|ಜುಲೈ|ಅಗಸ್ಟ್|ಸೆಪ್ಟಂಬರ್|ಅಕ್ಟೋಬರ್|ನವೆಂಬರ್|ಡಿಸೆಂಬರ್
KANNADA|DAY|U|ಸೋಮವಾರ|ಮಂಗಳವಾರ|ಬುಧವಾರ|ಗುರುವಾರ|ಶುಕ್ರವಾರ|ಶನಿವಾರ|ಭಾನುವಾರ
KANNADA|DAY|I|ಸೋಮವಾರ|ಮಂಗಳವಾರ|ಬುಧವಾರ|ಗುರುವಾರ|ಶುಕ್ರವಾರ|ಶನಿವಾರ|ಭಾನುವಾರ
KANNADA|DAY|L|ಸೋಮವಾರ|ಮಂಗಳವಾರ|ಬುಧವಾರ|ಗುರುವಾರ|ಶುಕ್ರವಾರ|ಶನಿವಾರ|ಭಾನುವಾರ
KANNADA|DY|U|ಸೋಮ|ಮಂಗಳ|ಬುಧು|ಗುರು|ಶುಕ್ರ|ಶನಿ|ಭಾನು
KANNADA|DY|I|ಸೋಮ|ಮಂಗಳ|ಬುಧು|ಗುರು|ಶುಕ್ರ|ಶನಿ|ಭಾನು
KANNADA|DY|L|ಸೋಮ|ಮಂಗಳ|ಬುಧು|ಗುರು|ಶುಕ್ರ|ಶನಿ|ಭಾನು
KANNADA|AM|U|ಪೂರ್ವಾಹ್ನ|ಅಪರಾಹ್ನ
KANNADA|AM|I|ಪೂರ್ವಾಹ್ನ|ಅಪರಾಹ್ನ
KANNADA|AM|L|ಪೂರ್ವಾಹ್ನ|ಅಪರಾಹ್ನ
KANNADA|A.M.|U|ಪೂರ್ವಾಹ್ನ|ಅಪರಾಹ್ನ
KANNADA|A.M.|I|ಪೂರ್ವಾಹ್ನ|ಅಪರಾಹ್ನ
KANNADA|A.M.|L|ಪೂರ್ವಾಹ್ನ|ಅಪರಾಹ್ನ
KANNADA|AD|U|ಕ್ರಿ.ಶ.|ಕ್ರಿ.ಪೂ.
KANNADA|AD|I|ಕ್ರಿ.ಶ.|ಕ್ರಿ.ಪೂ.
KANNADA|AD|L|ಕ್ರಿ.ಶ.|ಕ್ರಿ.ಪೂ.
KANNADA|A.D.|U|ಕ್ರಿ.ಶ.|ಕ್ರಿ.ಪೂ.
KANNADA|A.D.|I|ಕ್ರಿ.ಶ.|ಕ್ರಿ.ಪೂ.
KANNADA|A.D.|L|ಕ್ರಿ.ಶ.|ಕ್ರಿ.ಪೂ.
KHMER|MONTH|U|មករា|កុម្ភៈ|មិនា|មេសា|ឧសភា|មិថុនា|កក្កដា|សីហា|កញ្ញា|តុលា|វិច្ឆិកា|ធ្នូ
KHMER|MONTH|I|មករា|កុម្ភៈ|មិនា|មេសា|ឧសភា|មិថុនា|កក្កដា|សីហា|កញ្ញា|តុលា|វិច្ឆិកា|ធ្នូ
KHMER|MONTH|L|មករា|កុម្ភៈ|មិនា|មេសា|ឧសភា|មិថុនា|កក្កដា|សីហា|កញ្ញា|តុលា|វិច្ឆិកា|ធ្នូ
KHMER|MON|U|១|២|៣|៤|៥|៦|៧|៨|៩|១០|១១|១២
KHMER|MON|I|១|២|៣|៤|៥|៦|៧|៨|៩|១០|១១|១២
KHMER|MON|L|១|២|៣|៤|៥|៦|៧|៨|៩|១០|១១|១២
KHMER|DAY|U|ថ្ងៃច័ន្ទ|ថ្ងៃអង្គារ|ថ្ងៃពុធ|ថ្ងៃព្រហស្បតិ៍|ថ្ងៃសុក្រ|ថ្ងៃសៅរ៍|ថ្ងៃអាទិត្យ
KHMER|DAY|I|ថ្ងៃច័ន្ទ|ថ្ងៃអង្គារ|ថ្ងៃពុធ|ថ្ងៃព្រហស្បតិ៍|ថ្ងៃសុក្រ|ថ្ងៃសៅរ៍|ថ្ងៃអាទិត្យ
KHMER|DAY|L|ថ្ងៃច័ន្ទ|ថ្ងៃអង្គារ|ថ្ងៃពុធ|ថ្ងៃព្រហស្បតិ៍|ថ្ងៃសុក្រ|ថ្ងៃសៅរ៍|ថ្ងៃអាទិត្យ
KHMER|DY|U|ច|អ|ពុ|ព្រ|សុ|ស|អា
KHMER|DY|I|ច|អ|ពុ|ព្រ|សុ|ស|អា
KHMER|DY|L|ច|អ|ពុ|ព្រ|សុ|ស|អា
KHMER|AM|U|ព្រឹក|ល្ងាច
KHMER|AM|I|ព្រឹក|ល្ងាច
KHMER|AM|L|ព្រឹក|ល្ងាច
KHMER|A.M.|U|ព្រឹក|ល្ងាច
KHMER|A.M.|I|ព្រឹក|ល្ងាច
KHMER|A.M.|L|ព្រឹក|ល្ងាច
KHMER|AD|U|គ.ស.|មុន​
KHMER|AD|I|គ.ស.|មុន​
KHMER|AD|L|គ.ស.|មុន​
KHMER|A.D.|U|គ.ស.|មុន​
KHMER|A.D.|I|គ.ស.|មុន​
KHMER|A.D.|L|គ.ស.|មុន​
KOREAN|MONTH|U|1월|2월|3월|4월|5월|6월|7월|8월|9월|10월|11월|12월
KOREAN|MONTH|I|1월|2월|3월|4월|5월|6월|7월|8월|9월|10월|11월|12월
KOREAN|MONTH|L|1월|2월|3월|4월|5월|6월|7월|8월|9월|10월|11월|12월
KOREAN|MON|U|1월|2월|3월|4월|5월|6월|7월|8월|9월|10월|11월|12월
KOREAN|MON|I|1월|2월|3월|4월|5월|6월|7월|8월|9월|10월|11월|12월
KOREAN|MON|L|1월|2월|3월|4월|5월|6월|7월|8월|9월|10월|11월|12월
KOREAN|DAY|U|월요일|화요일|수요일|목요일|금요일|토요일|일요일
KOREAN|DAY|I|월요일|화요일|수요일|목요일|금요일|토요일|일요일
KOREAN|DAY|L|월요일|화요일|수요일|목요일|금요일|토요일|일요일
KOREAN|DY|U|월|화|수|목|금|토|일
KOREAN|DY|I|월|화|수|목|금|토|일
KOREAN|DY|L|월|화|수|목|금|토|일
KOREAN|AM|U|오전|오후
KOREAN|AM|I|오전|오후
KOREAN|AM|L|오전|오후
KOREAN|A.M.|U|오전|오후
KOREAN|A.M.|I|오전|오후
KOREAN|A.M.|L|오전|오후
KOREAN|AD|U|서기|기원전
KOREAN|AD|I|서기|기원전
KOREAN|AD|L|서기|기원전
KOREAN|A.D.|U|서기|기원전
KOREAN|A.D.|I|서기|기원전
KOREAN|A.D.|L|서기|기원전
KYRGYZ|MONTH|U|ЯНВАРЬ|ФЕВРАЛЬ|МАРТ|АПРЕЛЬ|МАЙ|ИЮНЬ|ИЮЛЬ|АВГУСТ|СЕНТЯБРЬ|ОКТЯБРЬ|НОЯБРЬ|ДЕКАБРЬ
KYRGYZ|MONTH|I|Январь|Февраль|Март|Апрель|Май|Июнь|Июль|Август|Сентябрь|Октябрь|Ноябрь|Декабрь
KYRGYZ|MONTH|L|январь|февраль|март|апрель|май|июнь|июль|август|сентябрь|октябрь|ноябрь|декабрь
KYRGYZ|MON|U|ЯНВ.|ФЕВ.|МАР.|АПР.|МАЙ|ИЮН.|ИЮЛ.|АВГ.|СЕН.|ОКТ.|НОЯ.|ДЕК.
KYRGYZ|MON|I|Янв.|Фев.|Мар.|Апр.|Май|Июн.|Июл.|Авг.|Сен.|Окт.|Ноя.|Дек.
KYRGYZ|MON|L|янв.|фев.|мар.|апр.|май|июн.|июл.|авг.|сен.|окт.|ноя.|дек.
KYRGYZ|DAY|U|ДҮЙШӨМБҮ|ШЕЙШЕМБИ|ШАРШЕМБИ|БЕЙШЕМБИ|ЖУМА|ИШЕМБИ|ЖЕКШЕМБИ
KYRGYZ|DAY|I|Дүйшөмбү|Шейшемби|Шаршемби|Бейшемби|Жума|Ишемби|Жекшемби
KYRGYZ|DAY|L|дүйшөмбү|шейшемби|шаршемби|бейшемби|жума|ишемби|жекшемби
KYRGYZ|DY|U|ДҮЙ.|ШЕЙШ.|ШАРШ.|БЕЙШ.|ЖУМА|ИШМ.|ЖЕК.
KYRGYZ|DY|I|Дүй.|Шейш.|Шарш.|Бейш.|Жума|Ишм.|Жек.
KYRGYZ|DY|L|дүй.|шейш.|шарш.|бейш.|жума|ишм.|жек.
KYRGYZ|AM|U|ТҢ|ТК
KYRGYZ|AM|I|Тң|Тк
KYRGYZ|AM|L|тң|тк
KYRGYZ|A.M.|U|ТҢ|ТК
KYRGYZ|A.M.|I|ТҢ|ТК
KYRGYZ|A.M.|L|тң|тк
KYRGYZ|AD|U|ᲐᲮ. Წ.|ᲫᲕ. Წ.
KYRGYZ|AD|I|Ახ. Წ.|Ძვ. Წ.
KYRGYZ|AD|L|ახ. წ.|ძვ. წ.
KYRGYZ|A.D.|U|ᲐᲮ. Წ.|ᲫᲕ. Წ.
KYRGYZ|A.D.|I|ᲐᲮ. Წ.|ᲫᲕ. Წ.
KYRGYZ|A.D.|L|ახ. წ.|ძვ. წ.
LAO|MONTH|U|ມັງກອນ|ກຸມພາ|ມີນາ|ເມສາ|ພຶດສະພາ|ມິຖຸນາ|ກໍລະກົດ|ສິງຫາ|ກັນຍາ|ຕຸລາ|ພະຈິກ|ທັນວາ
LAO|MONTH|I|ມັງກອນ|ກຸມພາ|ມີນາ|ເມສາ|ພຶດສະພາ|ມິຖຸນາ|ກໍລະກົດ|ສິງຫາ|ກັນຍາ|ຕຸລາ|ພະຈິກ|ທັນວາ
LAO|MONTH|L|ມັງກອນ|ກຸມພາ|ມີນາ|ເມສາ|ພຶດສະພາ|ມິຖຸນາ|ກໍລະກົດ|ສິງຫາ|ກັນຍາ|ຕຸລາ|ພະຈິກ|ທັນວາ
LAO|MON|U|ມ.ກฮ|ກ.ພ.|ມ຅.ນ.|ມ.ສ..|ພ.ພ.|ມິ.ຖ.|ກ.ລ.|ສ.ຫ.|ກ.ຍ.|ຕ.ລ.|ພ.ຈ.|ທ.ວ.
LAO|MON|I|ມ.ກฮ|ກ.ພ.|ມ຅.ນ.|ມ.ສ..|ພ.ພ.|ມິ.ຖ.|ກ.ລ.|ສ.ຫ.|ກ.ຍ.|ຕ.ລ.|ພ.ຈ.|ທ.ວ.
LAO|MON|L|ມ.ກฮ|ກ.ພ.|ມ຅.ນ.|ມ.ສ..|ພ.ພ.|ມິ.ຖ.|ກ.ລ.|ສ.ຫ.|ກ.ຍ.|ຕ.ລ.|ພ.ຈ.|ທ.ວ.
LAO|DAY|U|ວັນຈັນ|ວັນອັງຄານ|ວັນພຸດ|ວັນພະຫັດ|ວັນສຸກ|ວັນເສົາ|ວັນອາທິດ
LAO|DAY|I|ວັນຈັນ|ວັນອັງຄານ|ວັນພຸດ|ວັນພະຫັດ|ວັນສຸກ|ວັນເສົາ|ວັນອາທິດ
LAO|DAY|L|ວັນຈັນ|ວັນອັງຄານ|ວັນພຸດ|ວັນພະຫັດ|ວັນສຸກ|ວັນເສົາ|ວັນອາທິດ
LAO|DY|U|ຈ.|ອ.|ພ.|ພຫ.|ສກ.|ສ.|ອາ.
LAO|DY|I|ຈ.|ອ.|ພ.|ພຫ.|ສກ.|ສ.|ອາ.
LAO|DY|L|ຈ.|ອ.|ພ.|ພຫ.|ສກ.|ສ.|ອາ.
LAO|AM|U|ເຊົ້າ|ແລງ
LAO|AM|I|ເຊົ້າ|ແລງ
LAO|AM|L|ເຊົ້າ|ແລງ
LAO|A.M.|U|ເຊົ້າ|ແລງ
LAO|A.M.|I|ເຊົ້າ|ແລງ
LAO|A.M.|L|ເຊົ້າ|ແລງ
LAO|AD|U|ຄ.ສ.|ປີກ່ອນຄິດສະການທີ່
LAO|AD|I|ຄ.ສ.|ປີກ່ອນຄິດສະການທີ່
LAO|AD|L|ຄ.ສ.|ປີກ່ອນຄິດສະການທີ່
LAO|A.D.|U|ຄ.ສ.|ປີກ່ອນຄິດສະການທີ່
LAO|A.D.|I|ຄ.ສ.|ປີກ່ອນຄິດສະການທີ່
LAO|A.D.|L|ຄ.ສ.|ປີກ່ອນຄິດສະການທີ່
LATIN AMERICAN SPANISH|MONTH|U|ENERO|FEBRERO|MARZO|ABRIL|MAYO|JUNIO|JULIO|AGOSTO|SEPTIEMBRE|OCTUBRE|NOVIEMBRE|DICIEMBRE
LATIN AMERICAN SPANISH|MONTH|I|Enero|Febrero|Marzo|Abril|Mayo|Junio|Julio|Agosto|Septiembre|Octubre|Noviembre|Diciembre
LATIN AMERICAN SPANISH|MONTH|L|enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|octubre|noviembre|diciembre
LATIN AMERICAN SPANISH|MON|U|ENE|FEB|MAR|ABR|MAY|JUN|JUL|AGO|SEP|OCT|NOV|DIC
LATIN AMERICAN SPANISH|MON|I|Ene|Feb|Mar|Abr|May|Jun|Jul|Ago|Sep|Oct|Nov|Dic
LATIN AMERICAN SPANISH|MON|L|ene|feb|mar|abr|may|jun|jul|ago|sep|oct|nov|dic
LATIN AMERICAN SPANISH|DAY|U|LUNES|MARTES|MIÉRCOLES|JUEVES|VIERNES|SÁBADO|DOMINGO
LATIN AMERICAN SPANISH|DAY|I|Lunes|Martes|Miércoles|Jueves|Viernes|Sábado|Domingo
LATIN AMERICAN SPANISH|DAY|L|lunes|martes|miércoles|jueves|viernes|sábado|domingo
LATIN AMERICAN SPANISH|DY|U|LUN|MAR|MIÉ|JUE|VIE|SÁB|DOM
LATIN AMERICAN SPANISH|DY|I|Lun|Mar|Mié|Jue|Vie|Sáb|Dom
LATIN AMERICAN SPANISH|DY|L|lun|mar|mié|jue|vie|sáb|dom
LATIN AMERICAN SPANISH|AM|U|AM|PM
LATIN AMERICAN SPANISH|AM|I|Am|Pm
LATIN AMERICAN SPANISH|AM|L|AM|PM
LATIN AMERICAN SPANISH|A.M.|U|AM|PM
LATIN AMERICAN SPANISH|A.M.|I|AM|PM
LATIN AMERICAN SPANISH|A.M.|L|AM|PM
LATIN AMERICAN SPANISH|AD|U|DC|AC
LATIN AMERICAN SPANISH|AD|I|Dc|Ac
LATIN AMERICAN SPANISH|AD|L|DC|AC
LATIN AMERICAN SPANISH|A.D.|U|DC|AC
LATIN AMERICAN SPANISH|A.D.|I|DC|AC
LATIN AMERICAN SPANISH|A.D.|L|DC|AC
LATIN BOSNIAN|MONTH|U|JANUAR|FEBRUAR|MART|APRIL|MJ|JUNI|JULI|AUGUST|SEPTEMBAR|OKTOBAR|NOVEMBAR|DECEMBAR
LATIN BOSNIAN|MONTH|I|Januar|Februar|Mart|April|Mj|Juni|Juli|August|Septembar|Oktobar|Novembar|Decembar
LATIN BOSNIAN|MONTH|L|januar|februar|mart|april|mj|juni|juli|august|septembar|oktobar|novembar|decembar
LATIN BOSNIAN|MON|U|JAN|FEB|MAR|APR|MAJ|JUN|JUL|AUG|SEP|OKT|NOV|DEC
LATIN BOSNIAN|MON|I|Jan|Feb|Mar|Apr|Maj|Jun|Jul|Aug|Sep|Okt|Nov|Dec
LATIN BOSNIAN|MON|L|jan|feb|mar|apr|maj|jun|jul|aug|sep|okt|nov|dec
LATIN BOSNIAN|DAY|U|PONEDJELJAK|UTORAK|SRIJEDA|ČETVRTAK|PETAK|SUBOTA|NEDJELJA
LATIN BOSNIAN|DAY|I|Ponedjeljak|Utorak|Srijeda|Četvrtak|Petak|Subota|Nedjelja
LATIN BOSNIAN|DAY|L|ponedjeljak|utorak|srijeda|četvrtak|petak|subota|nedjelja
LATIN BOSNIAN|DY|U|PON|UTO|SRI|ČET|PET|SUB|NED
LATIN BOSNIAN|DY|I|Pon|Uto|Sri|Čet|Pet|Sub|Ned
LATIN BOSNIAN|DY|L|pon|uto|sri|čet|pet|sub|ned
LATIN BOSNIAN|AM|U|AM|PM
LATIN BOSNIAN|AM|I|Am|Pm
LATIN BOSNIAN|AM|L|AM|PM
LATIN BOSNIAN|A.M.|U|AM|PM
LATIN BOSNIAN|A.M.|I|AM|PM
LATIN BOSNIAN|A.M.|L|AM|PM
LATIN BOSNIAN|AD|U|N.E.|P.N.E.
LATIN BOSNIAN|AD|I|N.e.|P.n.e.
LATIN BOSNIAN|AD|L|n.e.|p.n.e.
LATIN BOSNIAN|A.D.|U|N.E.|P.N.E.
LATIN BOSNIAN|A.D.|I|N.E.|P.N.E.
LATIN BOSNIAN|A.D.|L|n.e.|p.n.e.
LATIN SERBIAN|MONTH|U|JANUAR|FEBRUAR|MART|APRIL|MAJ|JUN|JUL|AVGUST|SEPTEMBAR|OKTOBAR|NOVEMBAR|DECEMBAR
LATIN SERBIAN|MONTH|I|Januar|Februar|Mart|April|Maj|Jun|Jul|Avgust|Septembar|Oktobar|Novembar|Decembar
LATIN SERBIAN|MONTH|L|januar|februar|mart|april|maj|jun|jul|avgust|septembar|oktobar|novembar|decembar
LATIN SERBIAN|MON|U|JAN|FEB|MAR|APR|MAJ|JUN|JUL|AVG|SEP|OKT|NOV|DEC
LATIN SERBIAN|MON|I|Jan|Feb|Mar|Apr|Maj|Jun|Jul|Avg|Sep|Okt|Nov|Dec
LATIN SERBIAN|MON|L|jan|feb|mar|apr|maj|jun|jul|avg|sep|okt|nov|dec
LATIN SERBIAN|DAY|U|PONEDELJAK|UTORAK|SREDA|ČETVRTAK|PETAK|SUBOTA|NEDELJA
LATIN SERBIAN|DAY|I|Ponedeljak|Utorak|Sreda|Četvrtak|Petak|Subota|Nedelja
LATIN SERBIAN|DAY|L|ponedeljak|utorak|sreda|četvrtak|petak|subota|nedelja
LATIN SERBIAN|DY|U|PON|UTO|SRE|ČET|PET|SUB|NED
LATIN SERBIAN|DY|I|Pon|Uto|Sre|Čet|Pet|Sub|Ned
LATIN SERBIAN|DY|L|pon|uto|sre|čet|pet|sub|ned
LATIN SERBIAN|AM|U|AM|PM
LATIN SERBIAN|AM|I|Am|Pm
LATIN SERBIAN|AM|L|AM|PM
LATIN SERBIAN|A.M.|U|AM|PM
LATIN SERBIAN|A.M.|I|AM|PM
LATIN SERBIAN|A.M.|L|AM|PM
LATIN SERBIAN|AD|U||
LATIN SERBIAN|AD|I||
LATIN SERBIAN|AD|L||
LATIN SERBIAN|A.D.|U||
LATIN SERBIAN|A.D.|I||
LATIN SERBIAN|A.D.|L||
LATIN UZBEK|MONTH|U|YANVAR|FEVRAL|MART|APREL|MAY|IYUN|IYUL|AVGUST|SENTYABR|OKTYABR|NOYABR|DEKABR
LATIN UZBEK|MONTH|I|Yanvar|Fevral|Mart|Aprel|May|Iyun|Iyul|Avgust|Sentyabr|Oktyabr|Noyabr|Dekabr
LATIN UZBEK|MONTH|L|yanvar|fevral|mart|aprel|may|iyun|iyul|avgust|sentyabr|oktyabr|noyabr|dekabr
LATIN UZBEK|MON|U|YANVAR|FEVRAL|MART|APREL|MAY|IYUN|IYUL|AVGUST|SENTYABR|OKTYABR|NOYABR|DEKABR
LATIN UZBEK|MON|I|Yanvar|Fevral|Mart|Aprel|May|Iyun|Iyul|Avgust|Sentyabr|Oktyabr|Noyabr|Dekabr
LATIN UZBEK|MON|L|yanvar|fevral|mart|aprel|may|iyun|iyul|avgust|sentyabr|oktyabr|noyabr|dekabr
LATIN UZBEK|DAY|U|DUSHANBA|SESHANBA|CHORSHANBA|PAYSHANBA|JUMA|SHANBA|YAKSHANBA
LATIN UZBEK|DAY|I|Dushanba|Seshanba|Chorshanba|Payshanba|Juma|Shanba|Yakshanba
LATIN UZBEK|DAY|L|dushanba|seshanba|chorshanba|payshanba|juma|shanba|yakshanba
LATIN UZBEK|DY|U|DSH.|SESH.|CHR.|PSH.|JM.|SH.|YAK.
LATIN UZBEK|DY|I|Dsh.|Sesh.|Chr.|Psh.|Jm.|Sh.|Yak.
LATIN UZBEK|DY|L|dsh.|sesh.|chr.|psh.|jm.|sh.|yak.
LATIN UZBEK|AM|U|AM|PM
LATIN UZBEK|AM|I|Am|Pm
LATIN UZBEK|AM|L|AM|PM
LATIN UZBEK|A.M.|U|AM|PM
LATIN UZBEK|A.M.|I|AM|PM
LATIN UZBEK|A.M.|L|AM|PM
LATIN UZBEK|AD|U||
LATIN UZBEK|AD|I||
LATIN UZBEK|AD|L||
LATIN UZBEK|A.D.|U||
LATIN UZBEK|A.D.|I||
LATIN UZBEK|A.D.|L||
LATVIAN|MONTH|U|JANVĀRIS|FEBRUĀRIS|MARTS|APRĪLIS|MAIJS|JŪNIJS|JŪLIJS|AUGUSTS|SEPTEMBRIS|OKTOBRIS|NOVEMBRIS|DECEMBRIS
LATVIAN|MONTH|I|Janvāris|Februāris|Marts|Aprīlis|Maijs|Jūnijs|Jūlijs|Augusts|Septembris|Oktobris|Novembris|Decembris
LATVIAN|MONTH|L|janvāris|februāris|marts|aprīlis|maijs|jūnijs|jūlijs|augusts|septembris|oktobris|novembris|decembris
LATVIAN|MON|U|JAN|FEB|MAR|APR|MAI|JŪN|JŪL|AUG|SEP|OKT|NOV|DEC
LATVIAN|MON|I|Jan|Feb|Mar|Apr|Mai|Jūn|Jūl|Aug|Sep|Okt|Nov|Dec
LATVIAN|MON|L|jan|feb|mar|apr|mai|jūn|jūl|aug|sep|okt|nov|dec
LATVIAN|DAY|U|PIRMDIENA|OTRDIENA|TREŠDIENA|CETURTDIENA|PIEKTDIENA|SESTDIENA|SVĒTDIENA
LATVIAN|DAY|I|Pirmdiena|Otrdiena|Trešdiena|Ceturtdiena|Piektdiena|Sestdiena|Svētdiena
LATVIAN|DAY|L|pirmdiena|otrdiena|trešdiena|ceturtdiena|piektdiena|sestdiena|svētdiena
LATVIAN|DY|U|PR|OT|TR|CE|PK|SE|SV
LATVIAN|DY|I|Pr|Ot|Tr|Ce|Pk|Se|Sv
LATVIAN|DY|L|Pr|Ot|Tr|Ce|Pk|Se|Sv
LATVIAN|AM|U|PIRMS P.|PĒC P.
LATVIAN|AM|I|Pirms P.|Pēc P.
LATVIAN|AM|L|pirms p.|pēc p.
LATVIAN|A.M.|U|PIRMS P.|PĒC P.
LATVIAN|A.M.|I|PIRMS P.|PĒC P.
LATVIAN|A.M.|L|pirms p.|pēc p.
LATVIAN|AD|U|PĒC KR.|PR. KR.
LATVIAN|AD|I|Pēc Kr.|Pr. Kr.
LATVIAN|AD|L|pēc Kr.|pr. Kr.
LATVIAN|A.D.|U|PĒC KR.|PR. KR.
LATVIAN|A.D.|I|PĒC KR.|PR. KR.
LATVIAN|A.D.|L|pēc Kr.|pr. Kr.
LITHUANIAN|MONTH|U|SAUSIO|VASARIO|KOVO|BALANDŽIO|GEGUŽĖS|BIRŽELIO|LIEPOS|RUGPJŪČIO|RUGSĖJO|SPALIO|LAPKRIČIO|GRUODŽIO
LITHUANIAN|MONTH|I|Sausio|Vasario|Kovo|Balandžio|Gegužės|Birželio|Liepos|Rugpjūčio|Rugsėjo|Spalio|Lapkričio|Gruodžio
LITHUANIAN|MONTH|L|sausio|vasario|kovo|balandžio|gegužės|birželio|liepos|rugpjūčio|rugsėjo|spalio|lapkričio|gruodžio
LITHUANIAN|MON|U|SAU|VAS|KOV|BAL|GEG|BIR|LIE|RGP|RGS|SPL|LAP|GRD
LITHUANIAN|MON|I|Sau|Vas|Kov|Bal|Geg|Bir|Lie|Rgp|Rgs|Spl|Lap|Grd
LITHUANIAN|MON|L|sau|vas|kov|bal|geg|bir|lie|rgp|rgs|spl|lap|grd
LITHUANIAN|DAY|U|PIRMADIENIS|ANTRADIENIS|TREČIADIENIS|KETVIRTADIENIS|PENKTADIENIS|ŠEŠTADIENIS|SEKMADIENIS
LITHUANIAN|DAY|I|Pirmadienis|Antradienis|Trečiadienis|Ketvirtadienis|Penktadienis|Šeštadienis|Sekmadienis
LITHUANIAN|DAY|L|pirmadienis|antradienis|trečiadienis|ketvirtadienis|penktadienis|šeštadienis|sekmadienis
LITHUANIAN|DY|U|PR|AN|TR|KT|PN|ŠT|SK
LITHUANIAN|DY|I|Pr|An|Tr|Kt|Pn|Št|Sk
LITHUANIAN|DY|L|pr|an|tr|kt|pn|št|sk
LITHUANIAN|AM|U|AM|PM
LITHUANIAN|AM|I|Am|Pm
LITHUANIAN|AM|L|AM|PM
LITHUANIAN|A.M.|U|AM|PM
LITHUANIAN|A.M.|I|AM|PM
LITHUANIAN|A.M.|L|AM|PM
LITHUANIAN|AD|U|PO KR.|PR.KR.
LITHUANIAN|AD|I|Po Kr.|Pr.kr.
LITHUANIAN|AD|L|po Kr.|pr.Kr.
LITHUANIAN|A.D.|U|PO KR.|PR.KR.
LITHUANIAN|A.D.|I|PO KR.|PR.KR.
LITHUANIAN|A.D.|L|po Kr.|pr.Kr.
MACEDONIAN|MONTH|U|ЈАНУАРИ|ФЕВРУАРИ|МАРТ|АПРИЛ|МАЈ|ЈУНИ|ЈУЛИ|АВГУСТ|СЕПТЕМВРИ|ОКТОМВРИ|НОЕМВРИ|ДЕКЕМВРИ
MACEDONIAN|MONTH|I|Јануари|Февруари|Март|Април|Мај|Јуни|Јули|Август|Септември|Октомври|Ноември|Декември
MACEDONIAN|MONTH|L|јануари|февруари|март|април|мај|јуни|јули|август|септември|октомври|ноември|декември
MACEDONIAN|MON|U|ЈАН|ФЕВ|МАР|АПР|МАЈ|ЈУН|ЈУЛ|АВГ|СЕП|ОКТ|НОЕ|ДЕК
MACEDONIAN|MON|I|Јан|Фев|Мар|Апр|Мај|Јун|Јул|Авг|Сеп|Окт|Ное|Дек
MACEDONIAN|MON|L|јан|фев|мар|апр|мај|јун|јул|авг|сеп|окт|ное|дек
MACEDONIAN|DAY|U|ПОНЕДЕЛНИК|ВТОРНИК|СРЕДА|ЧЕТВРТОК|ПЕТОК|САБОТА|НЕДЕЛА
MACEDONIAN|DAY|I|Понеделник|Вторник|Среда|Четврток|Петок|Сабота|Недела
MACEDONIAN|DAY|L|понеделник|вторник|среда|четврток|петок|сабота|недела
MACEDONIAN|DY|U|ПОН|ВТР|СРД|ЧЕТ|ПЕТ|САБ|НЕД
MACEDONIAN|DY|I|Пон|Втр|Срд|Чет|Пет|Саб|Нед
MACEDONIAN|DY|L|пон|втр|срд|чет|пет|саб|нед
MACEDONIAN|AM|U|AM|PM
MACEDONIAN|AM|I|Am|Pm
MACEDONIAN|AM|L|AM|PM
MACEDONIAN|A.M.|U|AM|PM
MACEDONIAN|A.M.|I|AM|PM
MACEDONIAN|A.M.|L|AM|PM
MACEDONIAN|AD|U|АЕ.|ПР.Н.Е.
MACEDONIAN|AD|I|Ае.|Пр.н.е.
MACEDONIAN|AD|L|ае.|пр.н.е.
MACEDONIAN|A.D.|U|АЕ.|ПР.Н.Е.
MACEDONIAN|A.D.|I|АЕ.|ПР.Н.Е.
MACEDONIAN|A.D.|L|ае.|пр.н.е.
MALAY|MONTH|U|JANUARI|FEBRUARI|MAC|APRIL|MEI|JUN|JULAI|OGOS|SEPTEMBER|OKTOBER|NOVEMBER|DISEMBER
MALAY|MONTH|I|Januari|Februari|Mac|April|Mei|Jun|Julai|Ogos|September|Oktober|November|Disember
MALAY|MONTH|L|januari|februari|mac|april|mei|jun|julai|ogos|september|oktober|november|disember
MALAY|MON|U|JAN|FEB|MAC|APR|MEI|JUN|JUL|OGO|SEP|OKT|NOV|DIS
MALAY|MON|I|Jan|Feb|Mac|Apr|Mei|Jun|Jul|Ogo|Sep|Okt|Nov|Dis
MALAY|MON|L|jan|feb|mac|apr|mei|jun|jul|ogo|sep|okt|nov|dis
MALAY|DAY|U|ISNIN|SELASA|RABU|KHAMIS|JUMAAT|SABTU|AHAD
MALAY|DAY|I|Isnin|Selasa|Rabu|Khamis|Jumaat|Sabtu|Ahad
MALAY|DAY|L|isnin|selasa|rabu|khamis|jumaat|sabtu|ahad
MALAY|DY|U|ISNIN|SELASA|RABU|KHAMIS|JUMAAT|SABTU|AHAD
MALAY|DY|I|Isnin|Selasa|Rabu|Khamis|Jumaat|Sabtu|Ahad
MALAY|DY|L|isnin|selasa|rabu|khamis|jumaat|sabtu|ahad
MALAY|AM|U|PG|PTG/MLM
MALAY|AM|I|Pg|Ptg/mlm
MALAY|AM|L|PG|PTG/MLM
MALAY|A.M.|U|PG|PTG/MLM
MALAY|A.M.|I|PG|PTG/MLM
MALAY|A.M.|L|PG|PTG/MLM
MALAY|AD|U|MASIHI|SM
MALAY|AD|I|Masihi|Sm
MALAY|AD|L|Masihi|SM
MALAY|A.D.|U|MASIHI|SM
MALAY|A.D.|I|MASIHI|SM
MALAY|A.D.|L|Masihi|SM
MALAYALAM|MONTH|U|ജനവരി|ഫെബ്രവരി|മാര്ച്ച്|ഏപ്രില്|മെയ്|ജൂണ്|ജൂലൈ|ആഗസ്റ്റ്|സെപ്തംബര്|ഒക്ടോബര്|നവംബര്|ഡിസംബര്
MALAYALAM|MONTH|I|ജനവരി|ഫെബ്രവരി|മാര്ച്ച്|ഏപ്രില്|മെയ്|ജൂണ്|ജൂലൈ|ആഗസ്റ്റ്|സെപ്തംബര്|ഒക്ടോബര്|നവംബര്|ഡിസംബര്
MALAYALAM|MONTH|L|ജനവരി|ഫെബ്രവരി|മാര്ച്ച്|ഏപ്രില്|മെയ്|ജൂണ്|ജൂലൈ|ആഗസ്റ്റ്|സെപ്തംബര്|ഒക്ടോബര്|നവംബര്|ഡിസംബര്
MALAYALAM|MON|U|ജനവരി|ഫെബ്രവരി|മാര്ച്ച്|ഏപ്രില്|മെയ്|ജൂണ്|ജൂലൈ|ആഗസ്റ്റ്|സെപ്തംബര്|ഒക്ടോബര്|നവംബര്|ഡിസംബര്
MALAYALAM|MON|I|ജനവരി|ഫെബ്രവരി|മാര്ച്ച്|ഏപ്രില്|മെയ്|ജൂണ്|ജൂലൈ|ആഗസ്റ്റ്|സെപ്തംബര്|ഒക്ടോബര്|നവംബര്|ഡിസംബര്
MALAYALAM|MON|L|ജനവരി|ഫെബ്രവരി|മാര്ച്ച്|ഏപ്രില്|മെയ്|ജൂണ്|ജൂലൈ|ആഗസ്റ്റ്|സെപ്തംബര്|ഒക്ടോബര്|നവംബര്|ഡിസംബര്
MALAYALAM|DAY|U|തിങ്കള്ആഴ്ച|ചൊവ്വആഴ്ച|ബുധന്ആഴ്ച|വ്യാഴംആഴ്ച|വെള്ളിആഴ്ച|ശനിആഴ്ച|ഞായര്ആഴ്ച
MALAYALAM|DAY|I|തിങ്കള്ആഴ്ച|ചൊവ്വആഴ്ച|ബുധന്ആഴ്ച|വ്യാഴംആഴ്ച|വെള്ളിആഴ്ച|ശനിആഴ്ച|ഞായര്ആഴ്ച
MALAYALAM|DAY|L|തിങ്കള്ആഴ്ച|ചൊവ്വആഴ്ച|ബുധന്ആഴ്ച|വ്യാഴംആഴ്ച|വെള്ളിആഴ്ച|ശനിആഴ്ച|ഞായര്ആഴ്ച
MALAYALAM|DY|U|തിങ്കള്|ചൊവ്വ|ബുധന്|വ്യാഴം|വെള്ളി|ശനി|ഞായര്
MALAYALAM|DY|I|തിങ്കള്|ചൊവ്വ|ബുധന്|വ്യാഴം|വെള്ളി|ശനി|ഞായര്
MALAYALAM|DY|L|തിങ്കള്|ചൊവ്വ|ബുധന്|വ്യാഴം|വെള്ളി|ശനി|ഞായര്
MALAYALAM|AM|U|രാവിലെ|വൈകുന്നേരം
MALAYALAM|AM|I|രാവിലെ|വൈകുന്നേരം
MALAYALAM|AM|L|രാവിലെ|വൈകുന്നേരം
MALAYALAM|A.M.|U|രാവിലെ|വൈകുന്നേരം
MALAYALAM|A.M.|I|രാവിലെ|വൈകുന്നേരം
MALAYALAM|A.M.|L|രാവിലെ|വൈകുന്നേരം
MALAYALAM|AD|U|കൃ.വ.|കൃ.മു.
MALAYALAM|AD|I|കൃ.വ.|കൃ.മു.
MALAYALAM|AD|L|കൃ.വ.|കൃ.മു.
MALAYALAM|A.D.|U|കൃ.വ.|കൃ.മു.
MALAYALAM|A.D.|I|കൃ.വ.|കൃ.മു.
MALAYALAM|A.D.|L|കൃ.വ.|കൃ.മു.
MALTESE|MONTH|U|JANNAR|FRAR|MARZU|APRIL|MEJJU|ĠUNJU|LULJU|AWISSU|SETTEMBRU|OTTUBRU|NOVEMBRU|DIĊEMBRU
MALTESE|MONTH|I|Jannar|Frar|Marzu|April|Mejju|Ġunju|Lulju|Awissu|Settembru|Ottubru|Novembru|Diċembru
MALTESE|MONTH|L|Jannar|Frar|Marzu|April|Mejju|Ġunju|Lulju|Awissu|Settembru|Ottubru|Novembru|Diċembru
MALTESE|MON|U|JAN|FRA|MAR|APR|MEJ|ĠUN|LUL|AWI|SET|OTT|NOV|DIĊ
MALTESE|MON|I|Jan|Fra|Mar|Apr|Mej|Ġun|Lul|Awi|Set|Ott|Nov|Diċ
MALTESE|MON|L|Jan|Fra|Mar|Apr|Mej|Ġun|Lul|Awi|Set|Ott|Nov|Diċ
MALTESE|DAY|U|IT-TNEJN|IT-TLIETA|L-ERBGĦA|IL-ĦAMIS|IL-ĠIMGĦA|IS-SIBT|IL-ĦADD
MALTESE|DAY|I|It-Tnejn|It-Tlieta|L-Erbgħa|Il-Ħamis|Il-Ġimgħa|Is-Sibt|Il-Ħadd
MALTESE|DAY|L|It-Tnejn|It-Tlieta|L-Erbgħa|Il-Ħamis|Il-Ġimgħa|Is-Sibt|Il-Ħadd
MALTESE|DY|U|TNE|TLI|ERB|ĦAM|ĠIM|SIB|ĦAD
MALTESE|DY|I|Tne|Tli|Erb|Ħam|Ġim|Sib|Ħad
MALTESE|DY|L|Tne|Tli|Erb|Ħam|Ġim|Sib|Ħad
MALTESE|AM|U|QN|WN
MALTESE|AM|I|Qn|Wn
MALTESE|AM|L|QN|WN
MALTESE|A.M.|U|QN|WN
MALTESE|A.M.|I|QN|WN
MALTESE|A.M.|L|QN|WN
MALTESE|AD|U|WK|QK
MALTESE|AD|I|Wk|Qk
MALTESE|AD|L|WK|QK
MALTESE|A.D.|U|WK|QK
MALTESE|A.D.|I|WK|QK
MALTESE|A.D.|L|WK|QK
MARATHI|MONTH|U|जानेवारी|फेब्रृवारी|मार्च|एप्रील|मे|जून|जुलै|ऑगस्ट|सप्टेंबर|ऑक्टोबर|नोव्हेंबर|डिसेंबर
MARATHI|MONTH|I|जानेवारी|फेब्रृवारी|मार्च|एप्रील|मे|जून|जुलै|ऑगस्ट|सप्टेंबर|ऑक्टोबर|नोव्हेंबर|डिसेंबर
MARATHI|MONTH|L|जानेवारी|फेब्रृवारी|मार्च|एप्रील|मे|जून|जुलै|ऑगस्ट|सप्टेंबर|ऑक्टोबर|नोव्हेंबर|डिसेंबर
MARATHI|MON|U|जानेवारी|फेब्रृवारी|मार्च|एप्रील|मे|जून|जुलै|ऑगस्ट|सप्टेंबर|ऑक्टोबर|नोव्हेंबर|डिसेंबर
MARATHI|MON|I|जानेवारी|फेब्रृवारी|मार्च|एप्रील|मे|जून|जुलै|ऑगस्ट|सप्टेंबर|ऑक्टोबर|नोव्हेंबर|डिसेंबर
MARATHI|MON|L|जानेवारी|फेब्रृवारी|मार्च|एप्रील|मे|जून|जुलै|ऑगस्ट|सप्टेंबर|ऑक्टोबर|नोव्हेंबर|डिसेंबर
MARATHI|DAY|U|सोमवार|मंगळवार|बुधवार|गुरुवार|शुक्रवार|शनिवार|रविवार
MARATHI|DAY|I|सोमवार|मंगळवार|बुधवार|गुरुवार|शुक्रवार|शनिवार|रविवार
MARATHI|DAY|L|सोमवार|मंगळवार|बुधवार|गुरुवार|शुक्रवार|शनिवार|रविवार
MARATHI|DY|U|सोम|मंगळ|बुध|गुरु|शुक्र|शनि|रवि
MARATHI|DY|I|सोम|मंगळ|बुध|गुरु|शुक्र|शनि|रवि
MARATHI|DY|L|सोम|मंगळ|बुध|गुरु|शुक्र|शनि|रवि
MARATHI|AM|U|सकाळ|सायं
MARATHI|AM|I|सकाळ|सायं
MARATHI|AM|L|सकाळ|सायं
MARATHI|A.M.|U|सकाळ|सायं
MARATHI|A.M.|I|सकाळ|सायं
MARATHI|A.M.|L|सकाळ|सायं
MARATHI|AD|U|इ.|इ.पु.
MARATHI|AD|I|इ.|इ.पु.
MARATHI|AD|L|इ.|इ.पु.
MARATHI|A.D.|U|इ.|इ.पु.
MARATHI|A.D.|I|इ.|इ.पु.
MARATHI|A.D.|L|इ.|इ.पु.
MEXICAN SPANISH|MONTH|U|ENERO|FEBRERO|MARZO|ABRIL|MAYO|JUNIO|JULIO|AGOSTO|SEPTIEMBRE|OCTUBRE|NOVIEMBRE|DICIEMBRE
MEXICAN SPANISH|MONTH|I|Enero|Febrero|Marzo|Abril|Mayo|Junio|Julio|Agosto|Septiembre|Octubre|Noviembre|Diciembre
MEXICAN SPANISH|MONTH|L|enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|octubre|noviembre|diciembre
MEXICAN SPANISH|MON|U|ENE|FEB|MAR|ABR|MAY|JUN|JUL|AGO|SEP|OCT|NOV|DIC
MEXICAN SPANISH|MON|I|Ene|Feb|Mar|Abr|May|Jun|Jul|Ago|Sep|Oct|Nov|Dic
MEXICAN SPANISH|MON|L|ene|feb|mar|abr|may|jun|jul|ago|sep|oct|nov|dic
MEXICAN SPANISH|DAY|U|LUNES|MARTES|MIÉRCOLES|JUEVES|VIERNES|SÁBADO|DOMINGO
MEXICAN SPANISH|DAY|I|Lunes|Martes|Miércoles|Jueves|Viernes|Sábado|Domingo
MEXICAN SPANISH|DAY|L|lunes|martes|miércoles|jueves|viernes|sábado|domingo
MEXICAN SPANISH|DY|U|LUN|MAR|MIÉ|JUE|VIE|SÁB|DOM
MEXICAN SPANISH|DY|I|Lun|Mar|Mié|Jue|Vie|Sáb|Dom
MEXICAN SPANISH|DY|L|lun|mar|mié|jue|vie|sáb|dom
MEXICAN SPANISH|AM|U|AM|PM
MEXICAN SPANISH|AM|I|Am|Pm
MEXICAN SPANISH|AM|L|AM|PM
MEXICAN SPANISH|A.M.|U|AM|PM
MEXICAN SPANISH|A.M.|I|AM|PM
MEXICAN SPANISH|A.M.|L|AM|PM
MEXICAN SPANISH|AD|U|DC|AC
MEXICAN SPANISH|AD|I|Dc|Ac
MEXICAN SPANISH|AD|L|DC|AC
MEXICAN SPANISH|A.D.|U|DC|AC
MEXICAN SPANISH|A.D.|I|DC|AC
MEXICAN SPANISH|A.D.|L|DC|AC
NEPALI|MONTH|U|जनवरी|फेब्रुअरी|मार्च|अप्रिल|मे|जुन|जुलाई|अगस्त|सेप्टेम्बर|अक्टोबर|नोभेम्बर|डिसेम्बर
NEPALI|MONTH|I|जनवरी|फेब्रुअरी|मार्च|अप्रिल|मे|जुन|जुलाई|अगस्त|सेप्टेम्बर|अक्टोबर|नोभेम्बर|डिसेम्बर
NEPALI|MONTH|L|जनवरी|फेब्रुअरी|मार्च|अप्रिल|मे|जुन|जुलाई|अगस्त|सेप्टेम्बर|अक्टोबर|नोभेम्बर|डिसेम्बर
NEPALI|MON|U|जन|फेब|मार्च|अप्रि|मे|जुन|जुला|अग|सेप्ट|अक्टो|विहानी|बेलुकी
NEPALI|MON|I|जन|फेब|मार्च|अप्रि|मे|जुन|जुला|अग|सेप्ट|अक्टो|विहानी|बेलुकी
NEPALI|MON|L|जन|फेब|मार्च|अप्रि|मे|जुन|जुला|अग|सेप्ट|अक्टो|विहानी|बेलुकी
NEPALI|DAY|U|सोमबार|मङ्गलबार|बुधबार|बिहीबार|शुक्रबार|शनिबार|आइतबार
NEPALI|DAY|I|सोमबार|मङ्गलबार|बुधबार|बिहीबार|शुक्रबार|शनिबार|आइतबार
NEPALI|DAY|L|सोमबार|मङ्गलबार|बुधबार|बिहीबार|शुक्रबार|शनिबार|आइतबार
NEPALI|DY|U|सोम|मङ्गल|बुध|बिही|शुक्र|शनि|आइत
NEPALI|DY|I|सोम|मङ्गल|बुध|बिही|शुक्र|शनि|आइत
NEPALI|DY|L|सोम|मङ्गल|बुध|बिही|शुक्र|शनि|आइत
NEPALI|AM|U|विहानी|बेलुकी
NEPALI|AM|I|विहानी|बेलुकी
NEPALI|AM|L|विहानी|बेलुकी
NEPALI|A.M.|U|विहानी|बेलुकी
NEPALI|A.M.|I|विहानी|बेलुकी
NEPALI|A.M.|L|विहानी|बेलुकी
NEPALI|AD|U|सन्|ईसा पूर्व
NEPALI|AD|I|सन्|ईसा पूर्व
NEPALI|AD|L|सन्|ईसा पूर्व
NEPALI|A.D.|U|सन्|ईसा पूर्व
NEPALI|A.D.|I|सन्|ईसा पूर्व
NEPALI|A.D.|L|सन्|ईसा पूर्व
NORWEGIAN|MONTH|U|JANUAR|FEBRUAR|MARS|APRIL|MAI|JUNI|JULI|AUGUST|SEPTEMBER|OKTOBER|NOVEMBER|DESEMBER
NORWEGIAN|MONTH|I|Januar|Februar|Mars|April|Mai|Juni|Juli|August|September|Oktober|November|Desember
NORWEGIAN|MONTH|L|januar|februar|mars|april|mai|juni|juli|august|september|oktober|november|desember
NORWEGIAN|MON|U|JAN|FEB|MAR|APR|MAI|JUN|JUL|AUG|SEP|OKT|NOV|DES
NORWEGIAN|MON|I|Jan|Feb|Mar|Apr|Mai|Jun|Jul|Aug|Sep|Okt|Nov|Des
NORWEGIAN|MON|L|jan|feb|mar|apr|mai|jun|jul|aug|sep|okt|nov|des
NORWEGIAN|DAY|U|MANDAG|TIRSDAG|ONSDAG|TORSDAG|FREDAG|LØRDAG|SØNDAG
NORWEGIAN|DAY|I|Mandag|Tirsdag|Onsdag|Torsdag|Fredag|Lørdag|Søndag
NORWEGIAN|DAY|L|mandag|tirsdag|onsdag|torsdag|fredag|lørdag|søndag
NORWEGIAN|DY|U|MA|TI|ON|TO|FR|LØ|SØ
NORWEGIAN|DY|I|Ma|Ti|On|To|Fr|Lø|Sø
NORWEGIAN|DY|L|ma|ti|on|to|fr|lø|sø
NORWEGIAN|AM|U|AM|PM
NORWEGIAN|AM|I|Am|Pm
NORWEGIAN|AM|L|AM|PM
NORWEGIAN|A.M.|U|AM|PM
NORWEGIAN|A.M.|I|AM|PM
NORWEGIAN|A.M.|L|AM|PM
NORWEGIAN|AD|U|E.KR.|F.KR.
NORWEGIAN|AD|I|E.kr.|F.kr.
NORWEGIAN|AD|L|e.Kr.|f.Kr.
NORWEGIAN|A.D.|U|E.KR.|F.KR.
NORWEGIAN|A.D.|I|E.KR.|F.KR.
NORWEGIAN|A.D.|L|e.Kr.|f.Kr.
ORIYA|MONTH|U|ଜାନୁଆରୀ|େଫେବ୍ରୁଆରୀ|ମାର୍ଚ୍ଚ|ଏପ୍ରିଲ୍|ମଈ|ଜୁନ୍|ଜୁଲାଇ|ଅଗଷ୍ଟ|ସେପ୍ଟେମ୍ବର|ଅକ୍ଟୋବର|ନଭେମ୍ବର|ଡିସେମ୍ବର
ORIYA|MONTH|I|ଜାନୁଆରୀ|େଫେବ୍ରୁଆରୀ|ମାର୍ଚ୍ଚ|ଏପ୍ରିଲ୍|ମଈ|ଜୁନ୍|ଜୁଲାଇ|ଅଗଷ୍ଟ|ସେପ୍ଟେମ୍ବର|ଅକ୍ଟୋବର|ନଭେମ୍ବର|ଡିସେମ୍ବର
ORIYA|MONTH|L|ଜାନୁଆରୀ|େଫେବ୍ରୁଆରୀ|ମାର୍ଚ୍ଚ|ଏପ୍ରିଲ୍|ମଈ|ଜୁନ୍|ଜୁଲାଇ|ଅଗଷ୍ଟ|ସେପ୍ଟେମ୍ବର|ଅକ୍ଟୋବର|ନଭେମ୍ବର|ଡିସେମ୍ବର
ORIYA|MON|U|ଜାନୁଆରୀ|େଫେବ୍ରୁଆରୀ|ମାର୍ଚ୍ଚ|ଏପ୍ରିଲ୍|ମଈ|ଜୁନ୍|ଜୁଲାଇ|ଅଗଷ୍ଟ|ସେପ୍ଟେମ୍ବର|ଅକ୍ଟୋବର|ନଭେମ୍ବର|ଡିସେମ୍ବର
ORIYA|MON|I|ଜାନୁଆରୀ|େଫେବ୍ରୁଆରୀ|ମାର୍ଚ୍ଚ|ଏପ୍ରିଲ୍|ମଈ|ଜୁନ୍|ଜୁଲାଇ|ଅଗଷ୍ଟ|ସେପ୍ଟେମ୍ବର|ଅକ୍ଟୋବର|ନଭେମ୍ବର|ଡିସେମ୍ବର
ORIYA|MON|L|ଜାନୁଆରୀ|େଫେବ୍ରୁଆରୀ|ମାର୍ଚ୍ଚ|ଏପ୍ରିଲ୍|ମଈ|ଜୁନ୍|ଜୁଲାଇ|ଅଗଷ୍ଟ|ସେପ୍ଟେମ୍ବର|ଅକ୍ଟୋବର|ନଭେମ୍ବର|ଡିସେମ୍ବର
ORIYA|DAY|U|ସୋମବାର|ମଂଗଳବାର|ବୁଧବାର|ଗୁରୂବାର|ଶୁକ୍ରବାର|ଶନିବାର|ରବିବାର
ORIYA|DAY|I|ସୋମବାର|ମଂଗଳବାର|ବୁଧବାର|ଗୁରୂବାର|ଶୁକ୍ରବାର|ଶନିବାର|ରବିବାର
ORIYA|DAY|L|ସୋମବାର|ମଂଗଳବାର|ବୁଧବାର|ଗୁରୂବାର|ଶୁକ୍ରବାର|ଶନିବାର|ରବିବାର
ORIYA|DY|U|ସୋମ|ମଂଗଳ|ବୁଧ|ଗୁରୂ|ଶୁକ୍ର|ଶନି|ରବି
ORIYA|DY|I|ସୋମ|ମଂଗଳ|ବୁଧ|ଗୁରୂ|ଶୁକ୍ର|ଶନି|ରବି
ORIYA|DY|L|ସୋମ|ମଂଗଳ|ବୁଧ|ଗୁରୂ|ଶୁକ୍ର|ଶନି|ରବି
ORIYA|AM|U|ପ୍ରାତଃ|ସାଯଃ
ORIYA|AM|I|ପ୍ରାତଃ|ସାଯଃ
ORIYA|AM|L|ପ୍ରାତଃ|ସାଯଃ
ORIYA|A.M.|U|ପ୍ରାତଃ|ସାଯଃ
ORIYA|A.M.|I|ପ୍ରାତଃ|ସାଯଃ
ORIYA|A.M.|L|ପ୍ରାତଃ|ସାଯଃ
ORIYA|AD|U|ଇ.|ଇ.ପୁ.
ORIYA|AD|I|ଇ.|ଇ.ପୁ.
ORIYA|AD|L|ଇ.|ଇ.ପୁ.
ORIYA|A.D.|U|ଇ.|ଇ.ପୁ.
ORIYA|A.D.|I|ଇ.|ଇ.ପୁ.
ORIYA|A.D.|L|ଇ.|ଇ.ପୁ.
PERSIAN|MONTH|U|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
PERSIAN|MONTH|I|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
PERSIAN|MONTH|L|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
PERSIAN|MON|U|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
PERSIAN|MON|I|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
PERSIAN|MON|L|ژانویهٔ|فوریهٔ|مارس|آوریل|مهٔ|ژوئن|ژوئیهٔ|اوت|سپتامبر|اکتبر|نوامبر|دسامبر
PERSIAN|DAY|U|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
PERSIAN|DAY|I|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
PERSIAN|DAY|L|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
PERSIAN|DY|U|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
PERSIAN|DY|I|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
PERSIAN|DY|L|دوشنبه|سه‌شنبه|چهارشنبه|پنجشنبه|جمعه|شنبه|یکشنبه
PERSIAN|AM|U|ق.ظ|ب.ظ
PERSIAN|AM|I|ق.ظ|ب.ظ
PERSIAN|AM|L|ق.ظ|ب.ظ
PERSIAN|A.M.|U|ق.ظ|ب.ظ
PERSIAN|A.M.|I|ق.ظ|ب.ظ
PERSIAN|A.M.|L|ق.ظ|ب.ظ
PERSIAN|AD|U|م.|ق.م.
PERSIAN|AD|I|م.|ق.م.
PERSIAN|AD|L|م.|ق.م.
PERSIAN|A.D.|U|م.|ق.م.
PERSIAN|A.D.|I|م.|ق.م.
PERSIAN|A.D.|L|م.|ق.م.
POLISH|MONTH|U|STYCZEŃ|LUTY|MARZEC|KWIECIEŃ|MAJ|CZERWIEC|LIPIEC|SIERPIEŃ|WRZESIEŃ|PAŹDZIERNIK|LISTOPAD|GRUDZIEŃ
POLISH|MONTH|I|Styczeń|Luty|Marzec|Kwiecień|Maj|Czerwiec|Lipiec|Sierpień|Wrzesień|Październik|Listopad|Grudzień
POLISH|MONTH|L|styczeń|luty|marzec|kwiecień|maj|czerwiec|lipiec|sierpień|wrzesień|październik|listopad|grudzień
POLISH|MON|U|STY|LUT|MAR|KWI|MAJ|CZE|LIP|SIE|WRZ|PAŹ|LIS|GRU
POLISH|MON|I|Sty|Lut|Mar|Kwi|Maj|Cze|Lip|Sie|Wrz|Paź|Lis|Gru
POLISH|MON|L|sty|lut|mar|kwi|maj|cze|lip|sie|wrz|paź|lis|gru
POLISH|DAY|U|PONIEDZIAŁEK|WTOREK|ŚRODA|CZWARTEK|PIĄTEK|SOBOTA|NIEDZIELA
POLISH|DAY|I|Poniedziałek|Wtorek|Środa|Czwartek|Piątek|Sobota|Niedziela
POLISH|DAY|L|poniedziałek|wtorek|środa|czwartek|piątek|sobota|niedziela
POLISH|DY|U|PN|WT|ŚR|CZ|PT|SO|N
POLISH|DY|I|Pn|Wt|Śr|Cz|Pt|So|N
POLISH|DY|L|Pn|Wt|Śr|Cz|Pt|So|N
POLISH|AM|U|PRZED. POŁ.|PO. POŁ.
POLISH|AM|I|Przed. Poł.|Po. Poł.
POLISH|AM|L|przed. poł.|po. poł.
POLISH|A.M.|U|PRZED. POŁ.|PO. POŁ.
POLISH|A.M.|I|PRZED. POŁ.|PO. POŁ.
POLISH|A.M.|L|przed. poł.|po. poł.
POLISH|AD|U|N.E.|P.N.E.
POLISH|AD|I|N.e.|P.n.e.
POLISH|AD|L|n.e.|p.n.e.
POLISH|A.D.|U|N.E.|P.N.E.
POLISH|A.D.|I|N.E.|P.N.E.
POLISH|A.D.|L|n.e.|p.n.e.
PORTUGUESE|MONTH|U|JANEIRO|FEVEREIRO|MARÇO|ABRIL|MAIO|JUNHO|JULHO|AGOSTO|SETEMBRO|OUTUBRO|NOVEMBRO|DEZEMBRO
PORTUGUESE|MONTH|I|Janeiro|Fevereiro|Março|Abril|Maio|Junho|Julho|Agosto|Setembro|Outubro|Novembro|Dezembro
PORTUGUESE|MONTH|L|janeiro|fevereiro|março|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro
PORTUGUESE|MON|U|JAN|FEV|MAR|ABR|MAI|JUN|JUL|AGO|SET|OUT|NOV|DEZ
PORTUGUESE|MON|I|Jan|Fev|Mar|Abr|Mai|Jun|Jul|Ago|Set|Out|Nov|Dez
PORTUGUESE|MON|L|jan|fev|mar|abr|mai|jun|jul|ago|set|out|nov|dez
PORTUGUESE|DAY|U|SEGUNDA-FEIRA|TERÇA-FEIRA|QUARTA-FEIRA|QUINTA-FEIRA|SEXTA-FEIRA|SÁBADO|DOMINGO
PORTUGUESE|DAY|I|Segunda-Feira|Terça-Feira|Quarta-Feira|Quinta-Feira|Sexta-Feira|Sábado|Domingo
PORTUGUESE|DAY|L|segunda-feira|terça-feira|quarta-feira|quinta-feira|sexta-feira|sábado|domingo
PORTUGUESE|DY|U|SEG|TER|QUA|QUI|SEX|SÁB|DOM
PORTUGUESE|DY|I|Seg|Ter|Qua|Qui|Sex|Sáb|Dom
PORTUGUESE|DY|L|seg|ter|qua|qui|sex|sáb|dom
PORTUGUESE|AM|U|AM|PM
PORTUGUESE|AM|I|Am|Pm
PORTUGUESE|AM|L|AM|PM
PORTUGUESE|A.M.|U|AM|PM
PORTUGUESE|A.M.|I|AM|PM
PORTUGUESE|A.M.|L|AM|PM
PORTUGUESE|AD|U|DC|AC
PORTUGUESE|AD|I|Dc|Ac
PORTUGUESE|AD|L|DC|AC
PORTUGUESE|A.D.|U|DC|AC
PORTUGUESE|A.D.|I|DC|AC
PORTUGUESE|A.D.|L|DC|AC
PUNJABI|MONTH|U|ਜਨਵਰੀ|ਫਰਵਰੀ|ਮਾਰਚ|ਅਪ੍ਰੈਲ|ਮਈ|ਜੂਨ|ਜੁਲਾਈ|ਅਗੱਸਤ|ਸਤੰਬਰ|ਅਕਤੂਬਰ|ਨਵੰਬਰ|ਦਸੰਬਰ
PUNJABI|MONTH|I|ਜਨਵਰੀ|ਫਰਵਰੀ|ਮਾਰਚ|ਅਪ੍ਰੈਲ|ਮਈ|ਜੂਨ|ਜੁਲਾਈ|ਅਗੱਸਤ|ਸਤੰਬਰ|ਅਕਤੂਬਰ|ਨਵੰਬਰ|ਦਸੰਬਰ
PUNJABI|MONTH|L|ਜਨਵਰੀ|ਫਰਵਰੀ|ਮਾਰਚ|ਅਪ੍ਰੈਲ|ਮਈ|ਜੂਨ|ਜੁਲਾਈ|ਅਗੱਸਤ|ਸਤੰਬਰ|ਅਕਤੂਬਰ|ਨਵੰਬਰ|ਦਸੰਬਰ
PUNJABI|MON|U|ਜਨਵਰੀ|ਫਰਵਰੀ|ਮਾਰਚ|ਅਪ੍ਰੈਲ|ਮਈ|ਜੂਨ|ਜੁਲਾਈ|ਅਗੱਸਤ|ਸਤੰਬਰ|ਅਕਤੂਬਰ|ਨਵੰਬਰ|ਦਸੰਬਰ
PUNJABI|MON|I|ਜਨਵਰੀ|ਫਰਵਰੀ|ਮਾਰਚ|ਅਪ੍ਰੈਲ|ਮਈ|ਜੂਨ|ਜੁਲਾਈ|ਅਗੱਸਤ|ਸਤੰਬਰ|ਅਕਤੂਬਰ|ਨਵੰਬਰ|ਦਸੰਬਰ
PUNJABI|MON|L|ਜਨਵਰੀ|ਫਰਵਰੀ|ਮਾਰਚ|ਅਪ੍ਰੈਲ|ਮਈ|ਜੂਨ|ਜੁਲਾਈ|ਅਗੱਸਤ|ਸਤੰਬਰ|ਅਕਤੂਬਰ|ਨਵੰਬਰ|ਦਸੰਬਰ
PUNJABI|DAY|U|ਸੋਮਵਾਰ|ਮੰਗਲਵਾਰ|ਬੁੱਧਵਾਰ|ਵੀਰਵਾਰ|ਸ਼ੁੱਕਰਵਾਰ|ਸ਼ਨਿਚੱਰਵਾਰ|ਐਤਵਾਰ
PUNJABI|DAY|I|ਸੋਮਵਾਰ|ਮੰਗਲਵਾਰ|ਬੁੱਧਵਾਰ|ਵੀਰਵਾਰ|ਸ਼ੁੱਕਰਵਾਰ|ਸ਼ਨਿਚੱਰਵਾਰ|ਐਤਵਾਰ
PUNJABI|DAY|L|ਸੋਮਵਾਰ|ਮੰਗਲਵਾਰ|ਬੁੱਧਵਾਰ|ਵੀਰਵਾਰ|ਸ਼ੁੱਕਰਵਾਰ|ਸ਼ਨਿਚੱਰਵਾਰ|ਐਤਵਾਰ
PUNJABI|DY|U|ਸੋਮ|ਮੰਗਲ|ਬੁੱਧ|ਵੀਰ|ਸ਼ੁੱਕਰ|ਸ਼ਨਿਚੱਰ|ਐਤ
PUNJABI|DY|I|ਸੋਮ|ਮੰਗਲ|ਬੁੱਧ|ਵੀਰ|ਸ਼ੁੱਕਰ|ਸ਼ਨਿਚੱਰ|ਐਤ
PUNJABI|DY|L|ਸੋਮ|ਮੰਗਲ|ਬੁੱਧ|ਵੀਰ|ਸ਼ੁੱਕਰ|ਸ਼ਨਿਚੱਰ|ਐਤ
PUNJABI|AM|U|ਸਵੇਰੇ|ਸ਼ਾਮ
PUNJABI|AM|I|ਸਵੇਰੇ|ਸ਼ਾਮ
PUNJABI|AM|L|ਸਵੇਰੇ|ਸ਼ਾਮ
PUNJABI|A.M.|U|ਸਵੇਰੇ|ਸ਼ਾਮ
PUNJABI|A.M.|I|ਸਵੇਰੇ|ਸ਼ਾਮ
PUNJABI|A.M.|L|ਸਵੇਰੇ|ਸ਼ਾਮ
PUNJABI|AD|U|ਈ.|ਈ.ਪੂ.
PUNJABI|AD|I|ਈ.|ਈ.ਪੂ.
PUNJABI|AD|L|ਈ.|ਈ.ਪੂ.
PUNJABI|A.D.|U|ਈ.|ਈ.ਪੂ.
PUNJABI|A.D.|I|ਈ.|ਈ.ਪੂ.
PUNJABI|A.D.|L|ਈ.|ਈ.ਪੂ.
ROMANIAN|MONTH|U|IANUARIE|FEBRUARIE|MARTIE|APRILIE|MAI|IUNIE|IULIE|AUGUST|SEPTEMBRIE|OCTOMBRIE|NOIEMBRIE|DECEMBRIE
ROMANIAN|MONTH|I|Ianuarie|Februarie|Martie|Aprilie|Mai|Iunie|Iulie|August|Septembrie|Octombrie|Noiembrie|Decembrie
ROMANIAN|MONTH|L|ianuarie|februarie|martie|aprilie|mai|iunie|iulie|august|septembrie|octombrie|noiembrie|decembrie
ROMANIAN|MON|U|IAN|FEB|MAR|APR|MAI|IUN|IUL|AUG|SEP|OCT|NOI|DEC
ROMANIAN|MON|I|Ian|Feb|Mar|Apr|Mai|Iun|Iul|Aug|Sep|Oct|Noi|Dec
ROMANIAN|MON|L|ian|feb|mar|apr|mai|iun|iul|aug|sep|oct|noi|dec
ROMANIAN|DAY|U|LUNI|MARŢI|MIERCURI|JOI|VINERI|SÂMBĂTĂ|DUMINICĂ
ROMANIAN|DAY|I|Luni|Marţi|Miercuri|Joi|Vineri|Sâmbătă|Duminică
ROMANIAN|DAY|L|luni|marţi|miercuri|joi|vineri|sâmbătă|duminică
ROMANIAN|DY|U|L|MA|MI|J|V|S|D
ROMANIAN|DY|I|L|Ma|Mi|J|V|S|D
ROMANIAN|DY|L|l|ma|mi|j|v|s|d
ROMANIAN|AM|U|AM|PM
ROMANIAN|AM|I|Am|Pm
ROMANIAN|AM|L|AM|PM
ROMANIAN|A.M.|U|AM|PM
ROMANIAN|A.M.|I|AM|PM
ROMANIAN|A.M.|L|AM|PM
ROMANIAN|AD|U|EN|ÎEN
ROMANIAN|AD|I|En|Îen
ROMANIAN|AD|L|EN|ÎEN
ROMANIAN|A.D.|U|EN|ÎEN
ROMANIAN|A.D.|I|EN|ÎEN
ROMANIAN|A.D.|L|EN|ÎEN
RUSSIAN|MONTH|U|ЯНВАРЬ|ФЕВРАЛЬ|МАРТ|АПРЕЛЬ|МАЙ|ИЮНЬ|ИЮЛЬ|АВГУСТ|СЕНТЯБРЬ|ОКТЯБРЬ|НОЯБРЬ|ДЕКАБРЬ
RUSSIAN|MONTH|I|Январь|Февраль|Март|Апрель|Май|Июнь|Июль|Август|Сентябрь|Октябрь|Ноябрь|Декабрь
RUSSIAN|MONTH|L|январь|февраль|март|апрель|май|июнь|июль|август|сентябрь|октябрь|ноябрь|декабрь
RUSSIAN|MON|U|ЯНВ|ФЕВ|МАР|АПР|МАЙ|ИЮН|ИЮЛ|АВГ|СЕН|ОКТ|НОЯ|ДЕК
RUSSIAN|MON|I|Янв|Фев|Мар|Апр|Май|Июн|Июл|Авг|Сен|Окт|Ноя|Дек
RUSSIAN|MON|L|янв|фев|мар|апр|май|июн|июл|авг|сен|окт|ноя|дек
RUSSIAN|DAY|U|ПОНЕДЕЛЬНИК|ВТОРНИК|СРЕДА|ЧЕТВЕРГ|ПЯТНИЦА|СУББОТА|ВОСКРЕСЕНЬЕ
RUSSIAN|DAY|I|Понедельник|Вторник|Среда|Четверг|Пятница|Суббота|Воскресенье
RUSSIAN|DAY|L|понедельник|вторник|среда|четверг|пятница|суббота|воскресенье
RUSSIAN|DY|U|ПН|ВТ|СР|ЧТ|ПТ|СБ|ВС
RUSSIAN|DY|I|Пн|Вт|Ср|Чт|Пт|Сб|Вс
RUSSIAN|DY|L|пн|вт|ср|чт|пт|сб|вс
RUSSIAN|AM|U|AM|PM
RUSSIAN|AM|I|Am|Pm
RUSSIAN|AM|L|AM|PM
RUSSIAN|A.M.|U|AM|PM
RUSSIAN|A.M.|I|AM|PM
RUSSIAN|A.M.|L|AM|PM
RUSSIAN|AD|U|Н.З.|ДО Н.З.
RUSSIAN|AD|I|Н.з.|До Н.з.
RUSSIAN|AD|L|н.з.|до н.з.
RUSSIAN|A.D.|U|Н.З.|ДО Н.З.
RUSSIAN|A.D.|I|Н.З.|ДО Н.З.
RUSSIAN|A.D.|L|н.з.|до н.з.
SIMPLIFIED CHINESE|MONTH|U|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
SIMPLIFIED CHINESE|MONTH|I|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
SIMPLIFIED CHINESE|MONTH|L|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
SIMPLIFIED CHINESE|MON|U|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
SIMPLIFIED CHINESE|MON|I|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
SIMPLIFIED CHINESE|MON|L|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
SIMPLIFIED CHINESE|DAY|U|星期一|星期二|星期三|星期四|星期五|星期六|星期日
SIMPLIFIED CHINESE|DAY|I|星期一|星期二|星期三|星期四|星期五|星期六|星期日
SIMPLIFIED CHINESE|DAY|L|星期一|星期二|星期三|星期四|星期五|星期六|星期日
SIMPLIFIED CHINESE|DY|U|星期一|星期二|星期三|星期四|星期五|星期六|星期日
SIMPLIFIED CHINESE|DY|I|星期一|星期二|星期三|星期四|星期五|星期六|星期日
SIMPLIFIED CHINESE|DY|L|星期一|星期二|星期三|星期四|星期五|星期六|星期日
SIMPLIFIED CHINESE|AM|U|上午|下午
SIMPLIFIED CHINESE|AM|I|上午|下午
SIMPLIFIED CHINESE|AM|L|上午|下午
SIMPLIFIED CHINESE|A.M.|U|上午|下午
SIMPLIFIED CHINESE|A.M.|I|上午|下午
SIMPLIFIED CHINESE|A.M.|L|上午|下午
SIMPLIFIED CHINESE|AD|U|公元|公元前
SIMPLIFIED CHINESE|AD|I|公元|公元前
SIMPLIFIED CHINESE|AD|L|公元|公元前
SIMPLIFIED CHINESE|A.D.|U|公元|公元前
SIMPLIFIED CHINESE|A.D.|I|公元|公元前
SIMPLIFIED CHINESE|A.D.|L|公元|公元前
SINHALA|MONTH|U|ජනවාරි|පෙබරවාරි|මාර්තු|අප්‍රේල්|මැයි|ජූනි|ජූලි|අගෝස්තු|සැප්තැම්බර්|ඔක්තෝබර්|නොවැම්බර්|දෙසැම්බර්
SINHALA|MONTH|I|ජනවාරි|පෙබරවාරි|මාර්තු|අප්‍රේල්|මැයි|ජූනි|ජූලි|අගෝස්තු|සැප්තැම්බර්|ඔක්තෝබර්|නොවැම්බර්|දෙසැම්බර්
SINHALA|MONTH|L|ජනවාරි|පෙබරවාරි|මාර්තු|අප්‍රේල්|මැයි|ජූනි|ජූලි|අගෝස්තු|සැප්තැම්බර්|ඔක්තෝබර්|නොවැම්බර්|දෙසැම්බර්
SINHALA|MON|U|ජන|පෙබ|මාර්තු|අප්‍රේල්|මැයි|ජූනි|ජූලි|අගෝ|සැප්|ඔක්|නොවැ|දෙසැ
SINHALA|MON|I|ජන|පෙබ|මාර්තු|අප්‍රේල්|මැයි|ජූනි|ජූලි|අගෝ|සැප්|ඔක්|නොවැ|දෙසැ
SINHALA|MON|L|ජන|පෙබ|මාර්තු|අප්‍රේල්|මැයි|ජූනි|ජූලි|අගෝ|සැප්|ඔක්|නොවැ|දෙසැ
SINHALA|DAY|U|සඳුදා|අඟහරුවාදා|බදාදා|බ්‍රහස්පතින්දා|සිකුරාදා|සෙනසුරාදා|ඉරිදා
SINHALA|DAY|I|සඳුදා|අඟහරුවාදා|බදාදා|බ්‍රහස්පතින්දා|සිකුරාදා|සෙනසුරාදා|ඉරිදා
SINHALA|DAY|L|සඳුදා|අඟහරුවාදා|බදාදා|බ්‍රහස්පතින්දා|සිකුරාදා|සෙනසුරාදා|ඉරිදා
SINHALA|DY|U|සඳු|අඟ|බදා|බ්‍රහ|සිකු|සෙන|ඉරි
SINHALA|DY|I|සඳු|අඟ|බදා|බ්‍රහ|සිකු|සෙන|ඉරි
SINHALA|DY|L|සඳු|අඟ|බදා|බ්‍රහ|සිකු|සෙන|ඉරි
SINHALA|AM|U|පෙ.ව.|ප.ව.
SINHALA|AM|I|පෙ.ව.|ප.ව.
SINHALA|AM|L|පෙ.ව.|ප.ව.
SINHALA|A.M.|U|පෙ.ව.|ප.ව.
SINHALA|A.M.|I|පෙ.ව.|ප.ව.
SINHALA|A.M.|L|පෙ.ව.|ප.ව.
SINHALA|AD|U|ක්‍රි.ව.|ක්‍රි.පූ.
SINHALA|AD|I|ක්‍රි.ව.|ක්‍රි.පූ.
SINHALA|AD|L|ක්‍රි.ව.|ක්‍රි.පූ.
SINHALA|A.D.|U|ක්‍රි.ව.|ක්‍රි.පූ.
SINHALA|A.D.|I|ක්‍රි.ව.|ක්‍රි.පූ.
SINHALA|A.D.|L|ක්‍රි.ව.|ක්‍රි.පූ.
SLOVAK|MONTH|U|JANUÁR|FEBRUÁR|MAREC|APRÍL|MÁJ|JÚN|JÚL|AUGUST|SEPTEMBER|OKTÓBER|NOVEMBER|DECEMBER
SLOVAK|MONTH|I|Január|Február|Marec|Apríl|Máj|Jún|Júl|August|September|Október|November|December
SLOVAK|MONTH|L|január|február|marec|apríl|máj|jún|júl|august|september|október|november|december
SLOVAK|MON|U|JAN|FEB|MAR|APR|MÁJ|JÚN|JÚL|AUG|SEP|OKT|NOV|DEC
SLOVAK|MON|I|Jan|Feb|Mar|Apr|Máj|Jún|Júl|Aug|Sep|Okt|Nov|Dec
SLOVAK|MON|L|jan|feb|mar|apr|máj|jún|júl|aug|sep|okt|nov|dec
SLOVAK|DAY|U|PONDELOK|UTOROK|STREDA|ŠTVRTOK|PIATOK|SOBOTA|NEDEĽA
SLOVAK|DAY|I|Pondelok|Utorok|Streda|Štvrtok|Piatok|Sobota|Nedeľa
SLOVAK|DAY|L|pondelok|utorok|streda|štvrtok|piatok|sobota|nedeľa
SLOVAK|DY|U|PO|UT|ST|ŠT|PI|SO|NE
SLOVAK|DY|I|Po|Ut|St|Št|Pi|So|Ne
SLOVAK|DY|L|po|ut|st|št|pi|so|ne
SLOVAK|AM|U|DOPOLUDNIE|POPOLUDNIE
SLOVAK|AM|I|Dopoludnie|Popoludnie
SLOVAK|AM|L|dopoludnie|popoludnie
SLOVAK|A.M.|U|DOPOLUDNIE|POPOLUDNIE
SLOVAK|A.M.|I|DOPOLUDNIE|POPOLUDNIE
SLOVAK|A.M.|L|dopoludnie|popoludnie
SLOVAK|AD|U|N.L.|PR.N.L.
SLOVAK|AD|I|N.l.|Pr.n.l.
SLOVAK|AD|L|n.l.|pr.n.l.
SLOVAK|A.D.|U|N.L.|PR.N.L.
SLOVAK|A.D.|I|N.L.|PR.N.L.
SLOVAK|A.D.|L|n.l.|pr.n.l.
SLOVENIAN|MONTH|U|JANUAR|FEBRUAR|MAREC|APRIL|MAJ|JUNIJ|JULIJ|AVGUST|SEPTEMBER|OKTOBER|NOVEMBER|DECEMBER
SLOVENIAN|MONTH|I|Januar|Februar|Marec|April|Maj|Junij|Julij|Avgust|September|Oktober|November|December
SLOVENIAN|MONTH|L|januar|februar|marec|april|maj|junij|julij|avgust|september|oktober|november|december
SLOVENIAN|MON|U|JAN|FEB|MAR|APR|MAJ|JUN|JUL|AVG|SEP|OKT|NOV|DEC
SLOVENIAN|MON|I|Jan|Feb|Mar|Apr|Maj|Jun|Jul|Avg|Sep|Okt|Nov|Dec
SLOVENIAN|MON|L|jan|feb|mar|apr|maj|jun|jul|avg|sep|okt|nov|dec
SLOVENIAN|DAY|U|PONEDELJEK|TOREK|SREDA|ČETRTEK|PETEK|SOBOTA|NEDELJA
SLOVENIAN|DAY|I|Ponedeljek|Torek|Sreda|Četrtek|Petek|Sobota|Nedelja
SLOVENIAN|DAY|L|ponedeljek|torek|sreda|četrtek|petek|sobota|nedelja
SLOVENIAN|DY|U|PON|TOR|SRE|ČET|PET|SOB|NED
SLOVENIAN|DY|I|Pon|Tor|Sre|Čet|Pet|Sob|Ned
SLOVENIAN|DY|L|pon|tor|sre|čet|pet|sob|ned
SLOVENIAN|AM|U|DOP.|POP.
SLOVENIAN|AM|I|Dop.|Pop.
SLOVENIAN|AM|L|dop.|pop.
SLOVENIAN|A.M.|U|DOP.|POP.
SLOVENIAN|A.M.|I|DOP.|POP.
SLOVENIAN|A.M.|L|dop.|pop.
SLOVENIAN|AD|U|N.Š.|PR.N.Š.
SLOVENIAN|AD|I|N.š.|Pr.n.š.
SLOVENIAN|AD|L|n.š.|pr.n.š.
SLOVENIAN|A.D.|U|N.Š.|PR.N.Š.
SLOVENIAN|A.D.|I|N.Š.|PR.N.Š.
SLOVENIAN|A.D.|L|n.š.|pr.n.š.
SPANISH|MONTH|U|ENERO|FEBRERO|MARZO|ABRIL|MAYO|JUNIO|JULIO|AGOSTO|SEPTIEMBRE|OCTUBRE|NOVIEMBRE|DICIEMBRE
SPANISH|MONTH|I|Enero|Febrero|Marzo|Abril|Mayo|Junio|Julio|Agosto|Septiembre|Octubre|Noviembre|Diciembre
SPANISH|MONTH|L|enero|febrero|marzo|abril|mayo|junio|julio|agosto|septiembre|octubre|noviembre|diciembre
SPANISH|MON|U|ENE|FEB|MAR|ABR|MAY|JUN|JUL|AGO|SEP|OCT|NOV|DIC
SPANISH|MON|I|Ene|Feb|Mar|Abr|May|Jun|Jul|Ago|Sep|Oct|Nov|Dic
SPANISH|MON|L|ene|feb|mar|abr|may|jun|jul|ago|sep|oct|nov|dic
SPANISH|DAY|U|LUNES|MARTES|MIÉRCOLES|JUEVES|VIERNES|SÁBADO|DOMINGO
SPANISH|DAY|I|Lunes|Martes|Miércoles|Jueves|Viernes|Sábado|Domingo
SPANISH|DAY|L|lunes|martes|miércoles|jueves|viernes|sábado|domingo
SPANISH|DY|U|LUN|MAR|MIÉ|JUE|VIE|SÁB|DOM
SPANISH|DY|I|Lun|Mar|Mié|Jue|Vie|Sáb|Dom
SPANISH|DY|L|lun|mar|mié|jue|vie|sáb|dom
SPANISH|AM|U|AM|PM
SPANISH|AM|I|Am|Pm
SPANISH|AM|L|AM|PM
SPANISH|A.M.|U|AM|PM
SPANISH|A.M.|I|AM|PM
SPANISH|A.M.|L|AM|PM
SPANISH|AD|U|DC|AC
SPANISH|AD|I|Dc|Ac
SPANISH|AD|L|DC|AC
SPANISH|A.D.|U|DC|AC
SPANISH|A.D.|I|DC|AC
SPANISH|A.D.|L|DC|AC
SWAHILI|MONTH|U|JANUARI|FEBRUARI|MACHI|APRILI|MEI|JUNI|JULAI|AGOSTI|SEPTEMBA|OKTOBA|NOVEMBA|DESEMBA
SWAHILI|MONTH|I|Januari|Februari|Machi|Aprili|Mei|Juni|Julai|Agosti|Septemba|Oktoba|Novemba|Desemba
SWAHILI|MONTH|L|Januari|Februari|Machi|Aprili|Mei|Juni|Julai|Agosti|Septemba|Oktoba|Novemba|Desemba
SWAHILI|MON|U|JAN|FEB|MAC|APR|MEI|JUN|JUL|AGO|SEP|OKT|NOV|DES
SWAHILI|MON|I|Jan|Feb|Mac|Apr|Mei|Jun|Jul|Ago|Sep|Okt|Nov|Des
SWAHILI|MON|L|Jan|Feb|Mac|Apr|Mei|Jun|Jul|Ago|Sep|Okt|Nov|Des
SWAHILI|DAY|U|JUMATATU|JUMANNE|JUMATANO|ALHAMISI|IJUMAA|JUMAMOSI|JUMAPILI
SWAHILI|DAY|I|Jumatatu|Jumanne|Jumatano|Alhamisi|Ijumaa|Jumamosi|Jumapili
SWAHILI|DAY|L|Jumatatu|Jumanne|Jumatano|Alhamisi|Ijumaa|Jumamosi|Jumapili
SWAHILI|DY|U|J3|J4|J5|ALH|IJ|J1|J2
SWAHILI|DY|I|J3|J4|J5|Alh|Ij|J1|J2
SWAHILI|DY|L|J3|J4|J5|Alh|Ij|J1|J2
SWAHILI|AM|U|AM|PM
SWAHILI|AM|I|Am|Pm
SWAHILI|AM|L|AM|PM
SWAHILI|A.M.|U|AM|PM
SWAHILI|A.M.|I|AM|PM
SWAHILI|A.M.|L|AM|PM
SWAHILI|AD|U|BK|KK
SWAHILI|AD|I|Bk|Kk
SWAHILI|AD|L|BK|KK
SWAHILI|A.D.|U|BK|KK
SWAHILI|A.D.|I|BK|KK
SWAHILI|A.D.|L|BK|KK
SWEDISH|MONTH|U|JANUARI|FEBRUARI|MARS|APRIL|MAJ|JUNI|JULI|AUGUSTI|SEPTEMBER|OKTOBER|NOVEMBER|DECEMBER
SWEDISH|MONTH|I|Januari|Februari|Mars|April|Maj|Juni|Juli|Augusti|September|Oktober|November|December
SWEDISH|MONTH|L|januari|februari|mars|april|maj|juni|juli|augusti|september|oktober|november|december
SWEDISH|MON|U|JAN|FEB|MAR|APR|MAJ|JUN|JUL|AUG|SEP|OKT|NOV|DEC
SWEDISH|MON|I|Jan|Feb|Mar|Apr|Maj|Jun|Jul|Aug|Sep|Okt|Nov|Dec
SWEDISH|MON|L|jan|feb|mar|apr|maj|jun|jul|aug|sep|okt|nov|dec
SWEDISH|DAY|U|MÅNDAG|TISDAG|ONSDAG|TORSDAG|FREDAG|LÖRDAG|SÖNDAG
SWEDISH|DAY|I|Måndag|Tisdag|Onsdag|Torsdag|Fredag|Lördag|Söndag
SWEDISH|DAY|L|måndag|tisdag|onsdag|torsdag|fredag|lördag|söndag
SWEDISH|DY|U|MÅ|TI|ON|TO|FR|LÖ|SÖ
SWEDISH|DY|I|Må|Ti|On|To|Fr|Lö|Sö
SWEDISH|DY|L|må|ti|on|to|fr|lö|sö
SWEDISH|AM|U|AM|PM
SWEDISH|AM|I|Am|Pm
SWEDISH|AM|L|AM|PM
SWEDISH|A.M.|U|AM|PM
SWEDISH|A.M.|I|AM|PM
SWEDISH|A.M.|L|AM|PM
SWEDISH|AD|U|E.KR.|F.KR.
SWEDISH|AD|I|E.kr.|F.kr.
SWEDISH|AD|L|e.Kr.|f.Kr.
SWEDISH|A.D.|U|E.KR.|F.KR.
SWEDISH|A.D.|I|E.KR.|F.KR.
SWEDISH|A.D.|L|e.Kr.|f.Kr.
TAMIL|MONTH|U|ஜனவரி|பிப்ரவரி|மார்ச்|ஏப்ரல்|மே|ஜூன்|ஜூலை|ஆகஸ்ட்|செப்டம்பர்|அக்டோபர்|நவம்பர்|டிசம்பர்
TAMIL|MONTH|I|ஜனவரி|பிப்ரவரி|மார்ச்|ஏப்ரல்|மே|ஜூன்|ஜூலை|ஆகஸ்ட்|செப்டம்பர்|அக்டோபர்|நவம்பர்|டிசம்பர்
TAMIL|MONTH|L|ஜனவரி|பிப்ரவரி|மார்ச்|ஏப்ரல்|மே|ஜூன்|ஜூலை|ஆகஸ்ட்|செப்டம்பர்|அக்டோபர்|நவம்பர்|டிசம்பர்
TAMIL|MON|U|ஜன.|பிப்.|மார்.|ஏப்.|மே|ஜூன்|ஜூலை|ஆக.|செப்.|அக்.|நவ.|டிச.
TAMIL|MON|I|ஜன.|பிப்.|மார்.|ஏப்.|மே|ஜூன்|ஜூலை|ஆக.|செப்.|அக்.|நவ.|டிச.
TAMIL|MON|L|ஜன.|பிப்.|மார்.|ஏப்.|மே|ஜூன்|ஜூலை|ஆக.|செப்.|அக்.|நவ.|டிச.
TAMIL|DAY|U|திங்கட்கிழமை|செவ்வாய்|புதன்கிழமை|வியாழன்|வெள்ளி|சனிக்கிழமை|ஞாயிறு
TAMIL|DAY|I|திங்கட்கிழமை|செவ்வாய்|புதன்கிழமை|வியாழன்|வெள்ளி|சனிக்கிழமை|ஞாயிறு
TAMIL|DAY|L|திங்கட்கிழமை|செவ்வாய்|புதன்கிழமை|வியாழன்|வெள்ளி|சனிக்கிழமை|ஞாயிறு
TAMIL|DY|U|திங்கள்|செவவாய்|புதன்|வியாழன்|வெள்ளி|சனி|ஞாயிறு
TAMIL|DY|I|திங்கள்|செவவாய்|புதன்|வியாழன்|வெள்ளி|சனி|ஞாயிறு
TAMIL|DY|L|திங்கள்|செவவாய்|புதன்|வியாழன்|வெள்ளி|சனி|ஞாயிறு
TAMIL|AM|U|காலை|மாலை
TAMIL|AM|I|காலை|மாலை
TAMIL|AM|L|காலை|மாலை
TAMIL|A.M.|U|காலை|மாலை
TAMIL|A.M.|I|காலை|மாலை
TAMIL|A.M.|L|காலை|மாலை
TAMIL|AD|U|கி.பி.|கி.மு.
TAMIL|AD|I|கி.பி.|கி.மு.
TAMIL|AD|L|கி.பி.|கி.மு.
TAMIL|A.D.|U|கி.பி.|கி.மு.
TAMIL|A.D.|I|கி.பி.|கி.மு.
TAMIL|A.D.|L|கி.பி.|கி.மு.
TELUGU|MONTH|U|ಜనవరి|ఫిబ్రవరి|మార్చి|ఏప్రిల్|మే|జూన్|జూలై|ఆగస్టు|సెప్టెంబర్|అక్టోబర్|నవంబర్|డిసెంబర్
TELUGU|MONTH|I|ಜనవరి|ఫిబ్రవరి|మార్చి|ఏప్రిల్|మే|జూన్|జూలై|ఆగస్టు|సెప్టెంబర్|అక్టోబర్|నవంబర్|డిసెంబర్
TELUGU|MONTH|L|ಜనవరి|ఫిబ్రవరి|మార్చి|ఏప్రిల్|మే|జూన్|జూలై|ఆగస్టు|సెప్టెంబర్|అక్టోబర్|నవంబర్|డిసెంబర్
TELUGU|MON|U|ಜనవరి|ఫిబ్రవరి|మార్చి|ఏప్రిల్|మే|జూన్|జూలై|ఆగస్టు|సెప్టెంబర్|అక్టోబర్|నవంబర్|డిసెంబర్
TELUGU|MON|I|ಜనవరి|ఫిబ్రవరి|మార్చి|ఏప్రిల్|మే|జూన్|జూలై|ఆగస్టు|సెప్టెంబర్|అక్టోబర్|నవంబర్|డిసెంబర్
TELUGU|MON|L|ಜనవరి|ఫిబ్రవరి|మార్చి|ఏప్రిల్|మే|జూన్|జూలై|ఆగస్టు|సెప్టెంబర్|అక్టోబర్|నవంబర్|డిసెంబర్
TELUGU|DAY|U|సోమవారం|మంగళవారం|బుధవారం|గురువారం|శుక్రవారం|శనివారం|ఆదివారం
TELUGU|DAY|I|సోమవారం|మంగళవారం|బుధవారం|గురువారం|శుక్రవారం|శనివారం|ఆదివారం
TELUGU|DAY|L|సోమవారం|మంగళవారం|బుధవారం|గురువారం|శుక్రవారం|శనివారం|ఆదివారం
TELUGU|DY|U|సొమ|మంగళ|బుధ|గురు|శుక్ర|శని|ఆది
TELUGU|DY|I|సొమ|మంగళ|బుధ|గురు|శుక్ర|శని|ఆది
TELUGU|DY|L|సొమ|మంగళ|బుధ|గురు|శుక్ర|శని|ఆది
TELUGU|AM|U|ఉదయం|సాయంకాలం
TELUGU|AM|I|ఉదయం|సాయంకాలం
TELUGU|AM|L|ఉదయం|సాయంకాలం
TELUGU|A.M.|U|ఉదయం|సాయంకాలం
TELUGU|A.M.|I|ఉదయం|సాయంకాలం
TELUGU|A.M.|L|ఉదయం|సాయంకాలం
TELUGU|AD|U|క్రీ.శ|క్రీ.పూ
TELUGU|AD|I|క్రీ.శ|క్రీ.పూ
TELUGU|AD|L|క్రీ.శ|క్రీ.పూ
TELUGU|A.D.|U|క్రీ.శ|క్రీ.పూ
TELUGU|A.D.|I|క్రీ.శ|క్రీ.పూ
TELUGU|A.D.|L|క్రీ.శ|క్రీ.పూ
THAI|MONTH|U|มกราคม|กุมภาพันธ์|มีนาคม|เมษายน|พฤษภาคม|มิถุนายน|กรกฎาคม|สิงหาคม|กันยายน|ตุลาคม|พฤศจิกายน|ธันวาคม
THAI|MONTH|I|มกราคม|กุมภาพันธ์|มีนาคม|เมษายน|พฤษภาคม|มิถุนายน|กรกฎาคม|สิงหาคม|กันยายน|ตุลาคม|พฤศจิกายน|ธันวาคม
THAI|MONTH|L|มกราคม|กุมภาพันธ์|มีนาคม|เมษายน|พฤษภาคม|มิถุนายน|กรกฎาคม|สิงหาคม|กันยายน|ตุลาคม|พฤศจิกายน|ธันวาคม
THAI|MON|U|ม.ค.|ก.พ.|มี.ค.|เม.ย.|พ.ค.|มิ.ย.|ก.ค.|ส.ค.|ก.ย.|ต.ค.|พ.ย.|ธ.ค.
THAI|MON|I|ม.ค.|ก.พ.|มี.ค.|เม.ย.|พ.ค.|มิ.ย.|ก.ค.|ส.ค.|ก.ย.|ต.ค.|พ.ย.|ธ.ค.
THAI|MON|L|ม.ค.|ก.พ.|มี.ค.|เม.ย.|พ.ค.|มิ.ย.|ก.ค.|ส.ค.|ก.ย.|ต.ค.|พ.ย.|ธ.ค.
THAI|DAY|U|จันทร์|อังคาร|พุธ|พฤหัสบดี|ศุกร์|เสาร์|อาทิตย์
THAI|DAY|I|จันทร์|อังคาร|พุธ|พฤหัสบดี|ศุกร์|เสาร์|อาทิตย์
THAI|DAY|L|จันทร์|อังคาร|พุธ|พฤหัสบดี|ศุกร์|เสาร์|อาทิตย์
THAI|DY|U|จ.|อ.|พ.|พฤ.|ศ.|ส.|อา.
THAI|DY|I|จ.|อ.|พ.|พฤ.|ศ.|ส.|อา.
THAI|DY|L|จ.|อ.|พ.|พฤ.|ศ.|ส.|อา.
THAI|AM|U|AM|PM
THAI|AM|I|Am|Pm
THAI|AM|L|AM|PM
THAI|A.M.|U|AM|PM
THAI|A.M.|I|AM|PM
THAI|A.M.|L|AM|PM
THAI|AD|U|ค.ศ.|BC
THAI|AD|I|ค.ศ.|Bc
THAI|AD|L|ค.ศ.|BC
THAI|A.D.|U|ค.ศ.|BC
THAI|A.D.|I|ค.ศ.|BC
THAI|A.D.|L|ค.ศ.|BC
TRADITIONAL CHINESE|MONTH|U|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
TRADITIONAL CHINESE|MONTH|I|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
TRADITIONAL CHINESE|MONTH|L|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
TRADITIONAL CHINESE|MON|U|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
TRADITIONAL CHINESE|MON|I|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
TRADITIONAL CHINESE|MON|L|1月|2月|3月|4月|5月|6月|7月|8月|9月|10月|11月|12月
TRADITIONAL CHINESE|DAY|U|星期一|星期二|星期三|星期四|星期五|星期六|星期日
TRADITIONAL CHINESE|DAY|I|星期一|星期二|星期三|星期四|星期五|星期六|星期日
TRADITIONAL CHINESE|DAY|L|星期一|星期二|星期三|星期四|星期五|星期六|星期日
TRADITIONAL CHINESE|DY|U|星期一|星期二|星期三|星期四|星期五|星期六|星期日
TRADITIONAL CHINESE|DY|I|星期一|星期二|星期三|星期四|星期五|星期六|星期日
TRADITIONAL CHINESE|DY|L|星期一|星期二|星期三|星期四|星期五|星期六|星期日
TRADITIONAL CHINESE|AM|U|上午|下午
TRADITIONAL CHINESE|AM|I|上午|下午
TRADITIONAL CHINESE|AM|L|上午|下午
TRADITIONAL CHINESE|A.M.|U|上午|下午
TRADITIONAL CHINESE|A.M.|I|上午|下午
TRADITIONAL CHINESE|A.M.|L|上午|下午
TRADITIONAL CHINESE|AD|U|西元|西元前
TRADITIONAL CHINESE|AD|I|西元|西元前
TRADITIONAL CHINESE|AD|L|西元|西元前
TRADITIONAL CHINESE|A.D.|U|西元|西元前
TRADITIONAL CHINESE|A.D.|I|西元|西元前
TRADITIONAL CHINESE|A.D.|L|西元|西元前
TURKISH|MONTH|U|OCAK|ŞUBAT|MART|NISAN|MAYIS|HAZIRAN|TEMMUZ|AĞUSTOS|EYLÜL|EKIM|KASIM|ARALIK
TURKISH|MONTH|I|Ocak|Şubat|Mart|Nisan|Mayıs|Haziran|Temmuz|Ağustos|Eylül|Ekim|Kasım|Aralık
TURKISH|MONTH|L|ocak|şubat|mart|nisan|mayıs|haziran|temmuz|ağustos|eylül|ekim|kasım|aralık
TURKISH|MON|U|OCA|ŞUB|MAR|NIS|MAY|HAZ|TEM|AĞU|EYL|EKI|KAS|ARA
TURKISH|MON|I|Oca|Şub|Mar|Nis|May|Haz|Tem|Ağu|Eyl|Eki|Kas|Ara
TURKISH|MON|L|oca|şub|mar|nis|may|haz|tem|ağu|eyl|eki|kas|ara
TURKISH|DAY|U|PAZARTESI|SALI|ÇARŞAMBA|PERŞEMBE|CUMA|CUMARTESI|PAZAR
TURKISH|DAY|I|Pazartesi|Salı|Çarşamba|Perşembe|Cuma|Cumartesi|Pazar
TURKISH|DAY|L|pazartesi|salı|çarşamba|perşembe|cuma|cumartesi|pazar
TURKISH|DY|U|PZT|SAL|ÇAR|PER|CUM|CMT|PAZ
TURKISH|DY|I|Pzt|Sal|Çar|Per|Cum|Cmt|Paz
TURKISH|DY|L|pzt|sal|çar|per|cum|cmt|paz
TURKISH|AM|U|ÖÖ|ÖS
TURKISH|AM|I|Öö|Ös
TURKISH|AM|L|ÖÖ|ÖS
TURKISH|A.M.|U|ÖÖ|ÖS
TURKISH|A.M.|I|ÖÖ|ÖS
TURKISH|A.M.|L|ÖÖ|ÖS
TURKISH|AD|U|MS|MÖ
TURKISH|AD|I|Ms|Mö
TURKISH|AD|L|MS|MÖ
TURKISH|A.D.|U|MS|MÖ
TURKISH|A.D.|I|MS|MÖ
TURKISH|A.D.|L|MS|MÖ
TURKMEN|MONTH|U|ÝANWAR|FEWRAL|MART|APREL|MAÝ|IÝUN|IÝUL|AWGUST|SENTÝABR|OKTÝABR|NOÝABR|DEKABR
TURKMEN|MONTH|I|Ýanwar|Fewral|Mart|Aprel|Maý|Iýun|Iýul|Awgust|Sentýabr|Oktýabr|Noýabr|Dekabr
TURKMEN|MONTH|L|ýanwar|fewral|mart|aprel|maý|iýun|iýul|awgust|sentýabr|oktýabr|noýabr|dekabr
TURKMEN|MON|U|ÝAN|FEW|MART|APR|MAÝ|IÝUN|IÝUL|AWG|SEN|OKT|NOÝ|DEK
TURKMEN|MON|I|Ýan|Few|Mart|Apr|Maý|Iýun|Iýul|Awg|Sen|Okt|Noý|Dek
TURKMEN|MON|L|ýan|few|mart|apr|maý|iýun|iýul|awg|sen|okt|noý|dek
TURKMEN|DAY|U|DUŞENBE|SIŞENBE|ÇARŞENBE|PENŞENBE|ANNA|ŞENBE|ÝEKŞENBE
TURKMEN|DAY|I|Duşenbe|Sişenbe|Çarşenbe|Penşenbe|Anna|Şenbe|Ýekşenbe
TURKMEN|DAY|L|duşenbe|sişenbe|çarşenbe|penşenbe|anna|şenbe|ýekşenbe
TURKMEN|DY|U|DB|SB|ÇB|PB|AN|ŞB|ÝB
TURKMEN|DY|I|Db|Sb|Çb|Pb|An|Şb|Ýb
TURKMEN|DY|L|db|sb|çb|pb|an|şb|ýb
TURKMEN|AM|U|AM|PM
TURKMEN|AM|I|Am|Pm
TURKMEN|AM|L|AM|PM
TURKMEN|A.M.|U|AM|PM
TURKMEN|A.M.|I|AM|PM
TURKMEN|A.M.|L|AM|PM
TURKMEN|AD|U|BCE|CE
TURKMEN|AD|I|Bce|Ce
TURKMEN|AD|L|BCE|CE
TURKMEN|A.D.|U|BCE|CE
TURKMEN|A.D.|I|BCE|CE
TURKMEN|A.D.|L|BCE|CE
UKRAINIAN|MONTH|U|СІЧЕНЬ|ЛЮТИЙ|БЕРЕЗЕНЬ|КВІТЕНЬ|ТРАВЕНЬ|ЧЕРВЕНЬ|ЛИПЕНЬ|СЕРПЕНЬ|ВЕРЕСЕНЬ|ЖОВТЕНЬ|ЛИСТОПАД|ГРУДЕНЬ
UKRAINIAN|MONTH|I|Січень|Лютий|Березень|Квітень|Травень|Червень|Липень|Серпень|Вересень|Жовтень|Листопад|Грудень
UKRAINIAN|MONTH|L|січень|лютий|березень|квітень|травень|червень|липень|серпень|вересень|жовтень|листопад|грудень
UKRAINIAN|MON|U|СІЧ|ЛЮТ|БЕР|КВІ|ТРА|ЧЕР|ЛИП|СЕР|ВЕР|ЖОВ|ЛИС|ГРУ
UKRAINIAN|MON|I|Січ|Лют|Бер|Кві|Тра|Чер|Лип|Сер|Вер|Жов|Лис|Гру
UKRAINIAN|MON|L|січ|лют|бер|кві|тра|чер|лип|сер|вер|жов|лис|гру
UKRAINIAN|DAY|U|ПОНЕДІЛОК|ВІВТОРОК|СЕРЕДА|ЧЕТВЕР|П'ЯТНИЦЯ|СУБОТА|НЕДІЛЯ
UKRAINIAN|DAY|I|Понеділок|Вівторок|Середа|Четвер|П'ятниця|Субота|Неділя
UKRAINIAN|DAY|L|понеділок|вівторок|середа|четвер|п'ятниця|субота|неділя
UKRAINIAN|DY|U|ПН.|ВТ.|СР.|ЧТ.|ПТ.|СБ.|НД.
UKRAINIAN|DY|I|Пн.|Вт.|Ср.|Чт.|Пт.|Сб.|Нд.
UKRAINIAN|DY|L|пн.|вт.|ср.|чт.|пт.|сб.|нд.
UKRAINIAN|AM|U|AM|PM
UKRAINIAN|AM|I|Am|Pm
UKRAINIAN|AM|L|AM|PM
UKRAINIAN|A.M.|U|AM|PM
UKRAINIAN|A.M.|I|AM|PM
UKRAINIAN|A.M.|L|AM|PM
UKRAINIAN|AD|U|Н.Е.|ДО Н.Е.
UKRAINIAN|AD|I|Н.е.|До Н.е.
UKRAINIAN|AD|L|н.е.|до н.е.
UKRAINIAN|A.D.|U|Н.Е.|ДО Н.Е.
UKRAINIAN|A.D.|I|Н.Е.|ДО Н.Е.
UKRAINIAN|A.D.|L|н.е.|до н.е.
URDU|MONTH|U|جنوری|فروری|مارچ|اپریل|مئی|جون|جولائی|اگست|ستمبر|اکتوبر|نومبر|دسمبر
URDU|MONTH|I|جنوری|فروری|مارچ|اپریل|مئی|جون|جولائی|اگست|ستمبر|اکتوبر|نومبر|دسمبر
URDU|MONTH|L|جنوری|فروری|مارچ|اپریل|مئی|جون|جولائی|اگست|ستمبر|اکتوبر|نومبر|دسمبر
URDU|MON|U|جنوری|فروری|مارچ|اپریل|مئی|جون|جولائی|اگست|ستمبر|اکتوبر|نومبر|دسمبر
URDU|MON|I|جنوری|فروری|مارچ|اپریل|مئی|جون|جولائی|اگست|ستمبر|اکتوبر|نومبر|دسمبر
URDU|MON|L|جنوری|فروری|مارچ|اپریل|مئی|جون|جولائی|اگست|ستمبر|اکتوبر|نومبر|دسمبر
URDU|DAY|U|سوموار|منگل|بدھ|جمعرات|جمعہ|ہفتہ|اتوار
URDU|DAY|I|سوموار|منگل|بدھ|جمعرات|جمعہ|ہفتہ|اتوار
URDU|DAY|L|سوموار|منگل|بدھ|جمعرات|جمعہ|ہفتہ|اتوار
URDU|DY|U|پیر|منگل|بدھ|جمعرات|جمعہ|ہفتہ|اتوار
URDU|DY|I|پیر|منگل|بدھ|جمعرات|جمعہ|ہفتہ|اتوار
URDU|DY|L|پیر|منگل|بدھ|جمعرات|جمعہ|ہفتہ|اتوار
URDU|AM|U|AM|PM
URDU|AM|I|Am|Pm
URDU|AM|L|AM|PM
URDU|A.M.|U|AM|PM
URDU|A.M.|I|AM|PM
URDU|A.M.|L|AM|PM
URDU|AD|U|قبل مسیح|عیسوی
URDU|AD|I|قبل مسیح|عیسوی
URDU|AD|L|قبل مسیح|عیسوی
URDU|A.D.|U|قبل مسیح|عیسوی
URDU|A.D.|I|قبل مسیح|عیسوی
URDU|A.D.|L|قبل مسیح|عیسوی
VIETNAMESE|MONTH|U|THÁNG MỘT|THÁNG HAI|THÁNG BA|THÁNG TƯ|THÁNG NĂM|THÁNG SÁU|THÁNG BẢY|THÁNG TÁM|THÁNG CHÍN|THÁNG MƯỜI|THÁNG MƯỜI MỘT|THÁNG MƯỜI HAI
VIETNAMESE|MONTH|I|Tháng Một|Tháng Hai|Tháng Ba|Tháng Tư|Tháng Năm|Tháng Sáu|Tháng Bảy|Tháng Tám|Tháng Chín|Tháng Mười|Tháng Mười Một|Tháng Mười Hai
VIETNAMESE|MONTH|L|tháng một|tháng hai|tháng ba|tháng tư|tháng năm|tháng sáu|tháng bảy|tháng tám|tháng chín|tháng mười|tháng mười một|tháng mười hai
VIETNAMESE|MON|U|THÁNG MỘT|THÁNG HAI|THÁNG BA|THÁNG TƯ|THÁNG NĂM|THÁNG SÁU|THÁNG BẢY|THÁNG TÁM|THÁNG CHÍN|THÁNG MƯỜI|THÁNG MƯỜI MỘT|THÁNG MƯỜI HAI
VIETNAMESE|MON|I|Tháng Một|Tháng Hai|Tháng Ba|Tháng Tư|Tháng Năm|Tháng Sáu|Tháng Bảy|Tháng Tám|Tháng Chín|Tháng Mười|Tháng Mười Một|Tháng Mười Hai
VIETNAMESE|MON|L|tháng một|tháng hai|tháng ba|tháng tư|tháng năm|tháng sáu|tháng bảy|tháng tám|tháng chín|tháng mười|tháng mười một|tháng mười hai
VIETNAMESE|DAY|U|THỨ HAI|THỨ BA|THỨ TƯ|THỨ NĂM|THỨ SÁU|THỨ BẢY|CHỦ NHẬT
VIETNAMESE|DAY|I|Thứ Hai|Thứ Ba|Thứ Tư|Thứ Năm|Thứ Sáu|Thứ Bảy|Chủ Nhật
VIETNAMESE|DAY|L|thứ hai|thứ ba|thứ tư|thứ năm|thứ sáu|thứ bảy|chủ nhật
VIETNAMESE|DY|U|THỨ HAI|THỨ BA|THỨ TƯ|THỨ NĂM|THƯ ́SÁU|THƯ ́BẢY|CHỦ NHẬT
VIETNAMESE|DY|I|Thứ Hai|Thứ Ba|Thứ Tư|Thứ Năm|Thư ́sáu|Thư ́bảy|Chủ Nhật
VIETNAMESE|DY|L|thứ hai|thứ ba|thứ tư|thứ năm|thư ́sáu|thư ́bảy|chủ nhật
VIETNAMESE|AM|U|SÁNG|CHIỀU
VIETNAMESE|AM|I|Sáng|Chiều
VIETNAMESE|AM|L|Sáng|Chiều
VIETNAMESE|A.M.|U|SÁNG|CHIỀU
VIETNAMESE|A.M.|I|SÁNG|CHIỀU
VIETNAMESE|A.M.|L|Sáng|Chiều
VIETNAMESE|AD|U|AD|BC
VIETNAMESE|AD|I|Ad|Bc
VIETNAMESE|AD|L|AD|BC
VIETNAMESE|A.D.|U|AD|BC
VIETNAMESE|A.D.|I|AD|BC
VIETNAMESE|A.D.|L|AD|BC
"""

# language: (MONTH, MON, DAY, DY)
DATE_LANGUAGE_WIDTHS: dict[str, tuple[int, ...]] = {
    line.split('|')[0]: tuple(int(x) for x in line.split('|')[1:])
    for line in _WIDTHS.strip().splitlines()
}
# (language, element, case, names)
DATE_LANGUAGE_NAMES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = tuple(
    (fields[0], fields[1], fields[2], tuple(fields[3:]))
    for fields in (line.split('|') for line in _NAMES.strip().splitlines())
)
