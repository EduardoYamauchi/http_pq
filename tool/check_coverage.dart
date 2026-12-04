// Fails when the line coverage of lib/ is below a threshold.
//
// Usage:
//
//   dart test --coverage-path=coverage/lcov.info
//   dart run tool/check_coverage.dart coverage/lcov.info 99

import 'dart:io';

void main(List<String> arguments) {
  if (arguments.length != 2) {
    stderr.writeln(
      'Usage: dart run tool/check_coverage.dart <lcov-file> <minimum-percent>',
    );
    exitCode = 64;
    return;
  }
  final minimum = double.parse(arguments[1]);

  var counted = false;
  var total = 0;
  var covered = 0;
  for (final line in File(arguments[0]).readAsLinesSync()) {
    if (line.startsWith('SF:')) {
      final path = line.substring(3);
      counted = path.startsWith('lib/') || path.contains('/lib/');
    } else if (counted && line.startsWith('DA:')) {
      total++;
      if (int.parse(line.substring(3).split(',')[1]) > 0) covered++;
    }
  }
  if (total == 0) {
    stderr.writeln('No coverage data for lib/ in ${arguments[0]}.');
    exitCode = 1;
    return;
  }

  final percent = 100 * covered / total;
  stdout.writeln(
    'Line coverage of lib/: $covered of $total lines, '
    '${percent.toStringAsFixed(2)}%',
  );
  if (percent < minimum) {
    stderr.writeln('Below the required $minimum%.');
    exitCode = 1;
  }
}
