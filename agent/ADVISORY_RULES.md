# Rules for testing whether reading the vendor's advisory helps

Written on 20 December 2026, before any score was produced for this question.

**Question.** The agent gains from reading the public record. Does it gain more when it also reads the page the vendor wrote?

- **New period.** 19 September to 12 December 2026: 49,152 vulnerabilities that no method in this project has been scored on. The earlier test period (19 May to 18 September) is not used again. The LLM's knowledge ends on 18 May 2026.
- **Outcome.** Added to CISA's list 2 to 90 days after publication, as known on 18 December 2026. Recent cases have had less than 90 days, so some later attacks are still missing. This affects both sides of the comparison equally. Cases already listed by the day after publication are left out.
- **Ranking model.** The same logistic regression, trained only on cases whose outcome was known by 19 September 2026. As before, the agent studies its top 15% of each week. That group holds 38 later attacks.
- **Only pages that can be dated.** A page counts only if we can prove what it said at the end of the first day: a code commit (it can't change), a mailing-list post, a file in Git history, or a page whose own edit date is not later than that day. Everything else is refused. Example: the Siemens page for CVE-2026-110936 got a note about active attacks four days after publication, so it is refused.
- **Cases.** Every later attack in the studied group, and 300 others drawn at random (seed 0) from those with at least one link of a datable type. Only cases where a page could be read are compared. Up to 2 pages of 2,500 characters each, the vendor's advisory before code.
- **Compared.** The same model, instructions and answer form, once with the record only and once with the record and the page. Nothing else differs. The instructions are those already fixed in `graph.py`, with no tuning.
- **Main measure.** The agent's final order is the average of two positions, the ranking model's and the LLM's. We measure how often that order puts a later attack above another case (AUC), with the page minus without. 95% interval by resampling companies.
- **Success:** the difference is above zero and so is its whole interval. Otherwise we report that help was not shown.
- **Also reported:** attacks in the top third (the share of the studied group that fits the 5% budget), the LLM's order alone, reading the page only when the first risk is 20 or more, the result without pages that already speak of attacks, and what happened to attacks with no readable page.
- **Run once.** Cost limit for this test: 8 cents, inside the project's $1.

**What was known when these rules were written.** The list of later attacks and their links had been looked at, to find out which pages can be dated. No method had been scored except the ranking model alone (28 of the 52 attacks found with a 5% budget). With so few attacks, only a large effect can be shown.
