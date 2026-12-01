-- Which of the game's hosts an unhandled request was meant for, as reported by the relay.
ALTER TABLE unknown_requests ADD COLUMN host TEXT;
