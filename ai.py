import os
from dotenv import load_dotenv
from google import genai



# Load environment

load_dotenv()


API_KEY = os.getenv(
    "GEMINI_API_KEY"
)



client = None


if API_KEY:

    client = genai.Client(
        api_key=API_KEY
    )





def get_ai_analysis(url, analysis):

    """
    AI based cybersecurity explanation
    """



    risk = analysis["risk"]

    score = analysis["score"]

    reasons = analysis["reasons"]



    if reasons:

        indicators = "\n".join(
            [
                f"- {r}"
                for r in reasons
            ]
        )

    else:

        indicators = (
            "No suspicious indicators detected."
        )





    prompt = f"""

You are an expert cybersecurity analyst.

Perform a professional URL security audit.


Target URL:
{url}


Scanner Result:

Risk Level:
{risk}

Risk Score:
{score}/100


Detected Scanner Indicators:

{indicators}



IMPORTANT RULES:

- Verify whether the detected indicators are actually suspicious.
- Do not blindly trust the scanner result.
- Consider trusted domains like google.com, microsoft.com,
  openai.com, chatgpt.com as legitimate.
- Explain false positives if found.
- Do not claim a website is dangerous without evidence.


Generate report in this format:



🛡 SECURITY ANALYSIS REPORT


1. Summary
(Brief overview of this URL)


2. Domain Verification
(Explain whether the domain appears legitimate)


3. Threat Analysis
(List phishing indicators or explain why none exist)


4. Risk Assessment
(Explain the risk score)


5. Security Recommendation
(Give user safety advice)



Rules:

- Use simple English.
- Be professional.
- Maximum 250 words.
- Do not use markdown tables.

"""





    if client is None:

        return """

⚠️ AI ANALYSIS ERROR


Gemini API key not found.

Please check your .env file.

"""





    try:


        response = client.models.generate_content(

            model="gemini-3.1-flash-lite",

            contents=prompt

        )



        if response.text:

            return response.text



        return "No AI response generated."





    except Exception as e:


        try:


            response = client.models.generate_content(

                model="gemini-3.5-flash",

                contents=prompt

            )


            return response.text



        except Exception:


            return f"""

⚠️ AI SERVICE ERROR


AI analysis is currently unavailable.


Details:
{str(e)}

"""