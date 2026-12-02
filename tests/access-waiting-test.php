<?php
/** Post-checkout "setting up your access" decisions, without booting WordPress. */
$source = file_get_contents(__DIR__ . '/../access-platform-sso.php');
function source_method($source, $name) {
    $start = strpos($source, 'function ' . $name . '(');
    $start = strrpos(substr($source, 0, $start), "\n") + 1;
    $brace = strpos($source, '{', $start);
    $depth = 1;
    for ($end = $brace + 1; $depth; $end++) {
        if ($source[$end] === '{') $depth++;
        if ($source[$end] === '}') $depth--;
    }
    return substr($source, $start, $end - $start);
}
eval('class WaitSubject {
    const ACCESS_WAIT_MAX_SECONDS = 90;
    const ACCESS_WAIT_NEW_USER_WINDOW = 900;
    ' . source_method($source, 'access_wait_decision') . source_method($source, 'access_waiting_page_decision') . '}');
function expect($condition, $message) {
    if (!$condition) throw new RuntimeException($message);
}
$now = 1796229000;

// Who gets held on the waiting page after the SSO callback.
expect(WaitSubject::access_wait_decision(true, true, false, $now - 10, $now, false) === true, 'New Access buyer without membership must wait');
expect(WaitSubject::access_wait_decision(true, true, false, $now - 10, $now, true) === false, 'Buyer whose membership exists must go straight through');
expect(WaitSubject::access_wait_decision(false, true, false, $now - 10, $now, false) === false, 'Browser-initiated WordPress logins must never be held');
expect(WaitSubject::access_wait_decision(true, false, false, $now - 10, $now, false) === false, 'Sites without MemberPress must never be held');
expect(WaitSubject::access_wait_decision(true, true, true, $now - 10, $now, false) === false, 'Administrators must never be held');
expect(WaitSubject::access_wait_decision(true, true, false, $now - 3600, $now, false) === false, 'Established accounts without membership (lapsed) must not be held');
expect(WaitSubject::access_wait_decision(true, true, false, 0, $now, false) === false, 'Unknown registration time must not hold anyone');

// Each load of the waiting page.
expect(WaitSubject::access_waiting_page_decision(true, false, $now - 5, $now) === 'wait', 'Still provisioning within the window should keep waiting');
expect(WaitSubject::access_waiting_page_decision(true, true, $now - 5, $now) === 'continue', 'Membership granted should continue');
expect(WaitSubject::access_waiting_page_decision(true, false, $now - 90, $now) === 'continue', 'Waiting is capped at 90 seconds');
expect(WaitSubject::access_waiting_page_decision(false, false, $now - 5, $now) === 'continue', 'Logged-out visitors are never held');
expect(WaitSubject::access_waiting_page_decision(true, false, 0, $now) === 'continue', 'Missing start time must not hold anyone');
expect(WaitSubject::access_waiting_page_decision(true, false, $now + 3600, $now) === 'continue', 'A forged future start time must not hold anyone forever');

// Wiring: the callback consults the decision, and the waiting route is uncacheable.
expect(strpos($source, "should_wait_for_membership(\$wp_user, empty(\$state))") !== false, 'Callback must consult the waiting decision');
expect(strpos(source_method($source, 'mark_auth_request_uncacheable'), 'access_sso_waiting') !== false, 'Waiting page must never be cached');
expect(strpos(source_method($source, 'handle_access_waiting'), 'get_safe_redirect_url($next)') !== false, 'Waiting page must only continue to same-site URLs');
echo "Access waiting decisions passed.\n";
